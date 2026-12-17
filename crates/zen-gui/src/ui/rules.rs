//! 规则页：一个大文本域编辑 `config.filter.rules`（一行一条），停手 500ms 自动保存。
//!
//! 对齐 Go v3.2.3 `frontend/src/Rules/index.tsx`（权威源码副本见
//! `zen-plus-rs/测试临时/feat-20261209-1732/go-ref/frontend/src/Rules/index.tsx`；
//! 实机截图 `zen-plus-rs/测试临时/ui-authority-20261211/03-rules.png`）：
//!
//! - 顶部只有一个「? 帮助」按钮（`index.tsx:42-47`，用系统浏览器打开语法文档）；
//! - 一个占满剩余高度的大文本域（`rules__textarea { font-family: var(--font-mono);
//!   font-size: 0.9em; height: 100% !important }`），右下角可拖拽调高度；
//! - 保存是 `TextArea onChange` 里的 `useDebouncedCallback(..., 500)`（`index.tsx:30-40`）
//!   ——**没有**保存/导入/导出/模板按钮，这些原版没有的控件已移除。
//!
//! 落盘仍走 `ConfigStore::set_rules`（同步、原子写 config.json）；代理运行中额外 push
//! `Action::ReloadRules` 让后端重建规则集热替换（不重启代理）。

use std::sync::Arc;

use super::filters::{icon_button, Icon};
use super::{Action, AppView, Message};
use crate::backend::Backend;
use crate::i18n::tr;

/// 规则语法文档（与 Go 版 `Rules/index.tsx:11` 的 `HELP_URL` 同一目标）。
pub const RULES_SYNTAX_URL: &str = "https://docs.irbis.sh/docs/zen/reference/filter-list-synax/";

/// 自动保存的防抖窗口（毫秒）——对齐 go-ref `Rules/index.tsx:35` 的 500ms。
pub const AUTOSAVE_DEBOUNCE_MS: f64 = 500.0;

/// 编辑器最小高度（拖拽下限，避免缩到看不见）。
const MIN_EDITOR_H: f32 = 120.0;

/// 自动保存提示的显示时长（秒）；到点后不再画（不占布局）。
const STATUS_SHOW_SECS: f64 = 4.0;

/// 规则页本地状态。
pub struct RulesPage {
    /// 编辑器内容（一行一条）。
    pub text: String,
    /// 上次成功落盘到配置的文本：判断「是否还有未保存修改」的唯一基准。
    pub saved_text: String,
    /// 最近一次编辑的时刻（`egui` 的秒级 time），用于 500ms 防抖。
    pub last_edit_at: Option<f64>,
    /// 用户拖右下角后的编辑器高度；`None` = 占满剩余高度。
    pub editor_h: Option<f32>,
    pub message: Option<Message>,
    /// 提示出现的时刻（用于自动隐藏提示）。
    pub message_at: Option<f64>,
}

impl RulesPage {
    pub fn new(view: &AppView) -> Self {
        let text = rules_to_text(&view.config.filter.rules);
        Self {
            text: text.clone(),
            saved_text: text,
            last_edit_at: None,
            editor_h: None,
            message: None,
            message_at: None,
        }
    }
}

/// 编辑器文本 → 规则列表：按行切分、trim、丢空行。保留 `!` 开头的注释行（合法过滤语法）。
pub fn parse_rules_text(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// 规则列表 → 编辑器文本。
pub fn rules_to_text(rules: &[String]) -> String {
    rules.join("\n")
}

/// 是否还有未落盘的修改：只比较「规则集合」（空白行/trailing 空格不算改动）。
fn needs_save(page: &RulesPage) -> bool {
    parse_rules_text(&page.text) != parse_rules_text(&page.saved_text)
}

/// 防抖是否到期：`last_edit_at` 为 `None`（没有正在计时的编辑）＝立即保存。
fn autosave_due(now: f64, last_edit_at: Option<f64>) -> bool {
    last_edit_at.map_or(true, |t| now - t >= AUTOSAVE_DEBOUNCE_MS / 1000.0)
}

/// 编辑器内容 → 落盘（`ConfigStore::set_rules`）+ 运行中请求重载；成功后记录已保存文本。
///
/// 错误原样上抛，由调用方决定提示文案（不静默吞）。
fn autosave(
    page: &mut RulesPage,
    running: bool,
    ops: &mut Vec<Action>,
    backend: &Arc<dyn Backend>,
) -> zen_core::Result<usize> {
    let rules = parse_rules_text(&page.text);
    let count = rules.len();
    let saved = rules_to_text(&rules);
    backend.config().set_rules(rules)?;
    if running {
        ops.push(Action::ReloadRules);
    }
    page.saved_text = saved;
    page.last_edit_at = None;
    Ok(count)
}

/// 渲染规则页。
pub fn show(
    ui: &mut egui::Ui,
    view: &AppView,
    page: &mut RulesPage,
    ops: &mut Vec<Action>,
    backend: &Arc<dyn Backend>,
) {
    // 2026-12-11 对齐原版: 03-rules.png
    ui.spacing_mut().interact_size.y = 30.0;
    egui::Frame::new()
        .inner_margin(egui::Margin {
            left: 12,
            right: 12,
            top: 6,
            bottom: 0,
        })
        .show(ui, |ui| {
            // 顶部左「? 帮助」（go-ref `Rules/index.tsx:42-47`；实测按钮高≈30、左边 x≈21）
            ui.horizontal(|ui| {
                if icon_button(ui, Icon::Help, tr(view.lang, "帮助", "Help"), 0.0).clicked() {
                    ops.push(Action::OpenLink(RULES_SYNTAX_URL.to_string()));
                }
            });
            // `.rules__help-button { margin-bottom: 8px }`
            ui.add_space(8.0);

            let avail = ui.available_size();
            // 防御: 拖拽保存的高度可能大于窗口变矮后的可用高度，不夹紧会溢出到页面外
            // ｜依据: 03-rules.png 文本域占满剩余高度（zen-gui/src/ui/rules.rs:135-143）
            // ｜移除: 窗口高度固定/不可缩放后
            let editor_h = page
                .editor_h
                .unwrap_or(avail.y)
                .clamp(MIN_EDITOR_H, avail.y.max(MIN_EDITOR_H));
            let width = ui.available_width();
            // 2026-12-13 用户需求（对齐 Go 原版）：代理运行中禁止修改规则——文本框置灰 + 提示。
            let rules_running = view.running();
            if rules_running {
                ui.label(
                    egui::RichText::new(tr(
                        view.lang,
                        "请停止代理以修改规则",
                        "Stop the proxy to edit rules",
                    ))
                        .small()
                        .color(crate::theme::palette_of(ui).muted),
                );
            }
            // 文本域视口矩形（滚动区占满这块；右下角拖拽柄画在它右下角）
            let viewport =
                egui::Rect::from_min_size(ui.cursor().min, egui::vec2(width, editor_h));

            let mut editor_resp = None;
            super::scroll::area(
                ui,
                "rules_editor_scroll",
                super::scroll::Opts {
                    max_height: Some(editor_h),
                    ..Default::default()
                },
                |ui| {
                    // `min_size` 把文本域撑到视口高度（短内容也是整块白底，同原版
                    // `height:100%`）；内容更长时 TextEdit 自己变高、由外层滚动区滚动。
                    let resp = ui.add_enabled(
                        !rules_running,
                        egui::TextEdit::multiline(&mut page.text)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY)
                            .desired_rows(10)
                            .min_size(egui::vec2(
                                ui.available_width(),
                                (editor_h - 2.0).max(MIN_EDITOR_H),
                            ))
                            .hint_text(tr(
                                view.lang,
                                "在此添加您的自定义规则...",
                                "Add your custom rules here...",
                            )),
                    );
                    editor_resp = Some(resp);
                });

            let now = ui.input(|i| i.time);

            // 右下角拖拽柄（原版 `resize: vertical` 的等价物）：往上拖变矮、往下拖变高，
            // 上限＝当前可用高度（再高会被面板裁掉），下限 MIN_EDITOR_H。
            let grip = egui::Rect::from_min_size(
                egui::pos2(viewport.right() - 16.0, viewport.bottom() - 16.0),
                egui::vec2(14.0, 14.0),
            );
            let gresp = ui.interact(
                grip,
                ui.scope_id().with("rules_resize_grip"),
                egui::Sense::drag(),
            );
            let pal = crate::theme::palette_of(ui);
            if gresp.hovered() || gresp.dragged() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
            }
            if gresp.dragged() {
                let base = page.editor_h.unwrap_or(editor_h);
                // 防御: 拖拽增量为负时高度会掉到不可见，夹到最小可编辑高度
                // ｜依据: 03-rules.png 右下拖拽柄（zen-gui/src/ui/rules.rs:185-190）
                // ｜移除: 换成 Splitter 组件后
                page.editor_h =
                    Some((base + gresp.drag_delta().y).clamp(MIN_EDITOR_H, avail.y.max(MIN_EDITOR_H)));
            }
            {
                let painter = ui.painter();
                let c = grip.center();
                for i in 0..3 {
                    let off = i as f32 * 3.0;
                    painter.line_segment(
                        [
                            egui::pos2(c.x - 4.0 + off, c.y + 4.0),
                            egui::pos2(c.x + 4.0, c.y - 4.0 + off),
                        ],
                        egui::Stroke::new(1.0, pal.muted),
                    );
                }
            }

            // 自动保存：编辑后停手 500ms 或失焦时落盘（对齐原版防抖保存）。
            // 运行中禁改：编辑控件已置灰，这里也一并短路，避免任何路径把改动写进配置。
            if !rules_running {
                if let Some(resp) = &editor_resp {
                if resp.changed() {
                    page.last_edit_at = Some(now);
                }
                if needs_save(page) && (autosave_due(now, page.last_edit_at) || resp.lost_focus())
                {
                    match autosave(page, view.running(), ops, backend) {
                        Ok(count) => {
                            let tail = if view.running() {
                                tr(view.lang, "，正在重载…", ", reloading…")
                            } else {
                                tr(
                                    view.lang,
                                    "（代理未运行，下次启动生效）",
                                    " (proxy not running; takes effect on next start)",
                                )
                            };
                            page.message = Some(Message::ok(crate::trf!(view.lang, "已保存 {} 条规则{}", "Saved {} rules{}", count, tail)));
                            page.message_at = Some(now);
                        }
                        Err(e) => {
                            page.message = Some(Message::err(crate::trf!(view.lang, "保存规则失败：{}", "Failed to save rules: {}", e)));
                            page.message_at = Some(now);
                        }
                    }
                } else if needs_save(page) {
                    // 防抖窗口内：安排重绘，到点再落盘
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(100));
                }
                }
            }

            // 保存结果提示：浮在文本域右下角（不占布局，否则会把「占满剩余高度」挤掉）。
            if let (Some(msg), Some(at)) = (&page.message, page.message_at) {
                if now - at < STATUS_SHOW_SECS {
                    paint_status(ui, viewport, msg);
                }
            }
        });
}

/// 画一条浮动状态提示（保存成功/失败）在文本域右下角，不参与布局。
fn paint_status(ui: &egui::Ui, viewport: egui::Rect, msg: &Message) {
    let pal = crate::theme::palette_of(ui);
    let color = if msg.ok { pal.success } else { pal.danger };
    let galley = ui.painter().layout_no_wrap(
        msg.text.clone(),
        egui::FontId::proportional(12.0),
        color,
    );
    let pad = egui::vec2(6.0, 3.0);
    let size = galley.size() + 2.0 * pad;
    let mut min = egui::pos2(
        viewport.right() - size.x - 4.0,
        viewport.bottom() - size.y - 4.0,
    );
    if min.x < viewport.left() + 4.0 {
        min.x = viewport.left() + 4.0;
    }
    if min.y < viewport.top() + 4.0 {
        min.y = viewport.top() + 4.0;
    }
    let rect = egui::Rect::from_min_size(min, size);
    let corner = egui::CornerRadius::same(3);
    ui.painter().rect_filled(rect, corner, pal.input);
    ui.painter().rect_stroke(
        rect,
        corner,
        egui::Stroke::new(1.0, pal.border),
        egui::StrokeKind::Inside,
    );
    ui.painter().galley(rect.min + pad, galley, color);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_backend(tag: &str) -> Arc<dyn Backend> {
        let dir = zen_core::test_support::unique_dir(tag);
        let cfg =
            Arc::new(zen_core::config::ConfigStore::load_from(&dir).expect("load config"));
        Arc::new(crate::backend::MockBackend::new(cfg))
    }

    fn test_page(text: &str) -> RulesPage {
        RulesPage {
            text: text.to_string(),
            saved_text: text.to_string(),
            last_edit_at: None,
            editor_h: None,
            message: None,
            message_at: None,
        }
    }

    #[test]
    fn parse_rules_text_trims_and_drops_blank_lines() {
        let text = "  ||a.test^  \n\n\t||b.test^\r\n! 注释行\n##.ad\n   \n";
        assert_eq!(
            parse_rules_text(text),
            vec!["||a.test^", "||b.test^", "! 注释行", "##.ad"]
        );
        assert!(parse_rules_text("   \n\n").is_empty());
    }

    #[test]
    fn text_roundtrip() {
        let rules = vec!["||a.test^".to_string(), "!comment".to_string(), "##.ad".to_string()];
        let text = rules_to_text(&rules);
        assert_eq!(text, "||a.test^\n!comment\n##.ad");
        assert_eq!(parse_rules_text(&text), rules);
    }

    #[test]
    fn multiline_editor_text_is_preserved_verbatim() {
        // 长行/特殊字符不得被编辑器改写（只有保存时才 trim）
        let text = "||example.com/path?q=1^$script,domain=a.test\n\n||中文域名.test^";
        let parsed = parse_rules_text(text);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], "||example.com/path?q=1^$script,domain=a.test");
        assert_eq!(parsed[1], "||中文域名.test^");
    }

    /// 帮助按钮的目标必须与 Go 原版一致（`Rules/index.tsx:11` 的 HELP_URL）。
    #[test]
    fn syntax_url_matches_go_original() {
        assert_eq!(
            RULES_SYNTAX_URL,
            "https://docs.irbis.sh/docs/zen/reference/filter-list-synax/"
        );
    }

    #[test]
    fn needs_save_ignores_formatting_only_changes() {
        let mut page = test_page("||a.test^\n! 注释");
        assert!(!needs_save(&page), "刚载入不该判为待保存");
        page.text.push_str("\n||b.test^");
        assert!(needs_save(&page));
        // 只有空白差异 → 不算修改（与原版「按行 trim 后写配置」同口径）
        page.text = "  ||a.test^  \n\n! 注释  \n".to_string();
        assert!(!needs_save(&page));
    }

    #[test]
    fn autosave_due_uses_500ms_window() {
        assert!(autosave_due(10.0, None), "没有计时中的编辑 → 立即保存");
        assert!(!autosave_due(10.2, Some(10.0)), "500ms 内不落盘");
        assert!(autosave_due(10.5, Some(10.0)), "到 500ms 落盘");
    }

    #[test]
    fn autosave_writes_config_and_requests_reload_only_while_running() {
        let backend = test_backend("gui-rules-autosave");
        let mut page = test_page("旧");
        page.text = "  ||a.test^  \n\n\t||b.test^\r\n   \n".to_string();
        let mut ops = Vec::new();
        let count = autosave(&mut page, true, &mut ops, &backend).expect("autosave");
        assert_eq!(count, 2);
        assert_eq!(
            backend.config().rules(),
            vec!["||a.test^".to_string(), "||b.test^".to_string()]
        );
        assert_eq!(ops, vec![Action::ReloadRules], "运行中自动保存应触发重载");
        assert!(!needs_save(&page), "落盘后不再有待保存修改");

        let backend2 = test_backend("gui-rules-autosave-stopped");
        let mut page2 = test_page("");
        page2.text = "||c.test^".to_string();
        let mut ops2 = Vec::new();
        let count2 = autosave(&mut page2, false, &mut ops2, &backend2).expect("autosave");
        assert_eq!(count2, 1);
        assert!(ops2.is_empty(), "未运行不得触发重载");
        assert_eq!(backend2.config().rules(), vec!["||c.test^".to_string()]);
    }
}

/// 离屏渲染：从生产入口 `show()` 渲染真实配置快照，确认原版「帮助 + 大文本域」之外没有多余控件。
#[cfg(test)]
mod render_tests {
    use super::*;
    use crate::i18n::Lang;
    use zen_core::config::ConfigStore;

    fn collect_shape(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(t) => out.push(t.galley.job.text.clone()),
            egui::Shape::Vec(v) => v.iter().for_each(|s| collect_shape(s, out)),
            _ => {}
        }
    }

    fn render(text: &str) -> Vec<String> {
        let dir = zen_core::test_support::unique_dir("gui-rules-render");
        let config = Arc::new(ConfigStore::load_from(&dir).unwrap());
        let view = AppView {
            snap: zen_core::stats::StatsSnapshot::default(),
            port: None,
            backend_kind: "mock",
            config: config.snapshot(),
            lang: Lang::ZhCn,
            log_lines: Vec::new(),
            requests: Vec::new(),
            fonts_ok: true,
            list_update: None,
        sync: None,
        };
        let mut page = RulesPage::new(&view);
        page.text = text.to_string();
        page.saved_text = text.to_string();
        let mut ops: Vec<Action> = Vec::new();
        let backend = Arc::new(crate::backend::MockBackend::new(config));
        let be: Arc<dyn Backend> = backend;
        let ctx = egui::Context::default();
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(450.0, 670.0),
            )),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |ui| {
            show(ui, &view, &mut page, &mut ops, &be);
        });
        // 防御: 离屏测试没有渲染器消费纹理增量，epaint 在 Drop 时要求其为空
        // ｜依据: epaint-0.38.0/src/textures.rs:335-343｜移除: 接真实渲染器时删掉
        out.textures_delta.clear();
        let mut texts = Vec::new();
        for clipped in &out.shapes {
            collect_shape(&clipped.shape, &mut texts);
        }
        texts
    }

    /// 用户第 9 条：规则页＝「帮助」小按钮 + 大文本域；模板/插入模板/保存等原版没有的控件全消失。
    #[test]
    fn rules_page_matches_go_original() {
        let texts = render("||ads.example.com^");
        let has = |needle: &str| texts.iter().any(|t| t.contains(needle));
        for needle in ["帮助", "||ads.example.com^"] {
            assert!(has(needle), "缺少原版文案「{needle}」：{texts:?}");
        }
        for gone in [
            "保存并重载",
            "放弃修改",
            "导出到文件",
            "从文件导入",
            "语法帮助",
            "自定义规则（",
            "当前生效",
            "规则文件：",
            "筛选器规则",
        ] {
            assert!(!has(gone), "原版没有的控件/小字应移除「{gone}」：{texts:?}");
        }
    }
}
