//! 过滤器列表页：按类型查看列表、开关、复制链接/在浏览器中打开、立即更新订阅，
//! 「自定义」类型下提供新增（内联表单）与导入/导出（更多菜单）。
//!
//! 结构逐项对齐 Go v3.2.3 的 `frontend/src/FilterLists/index.tsx`（权威源码副本见
//! `zen-plus-rs/测试临时/feat-20261209-1732/go-ref/frontend/src/FilterLists/index.tsx`；
//! 实机截图 `zen-plus-rs/测试临时/ui-authority-20261211/02-filters.png`）。
//!
//! 布局要点（全部来自原版源码/截图，不是自创）：
//! - 顶部一行：左「类型」下拉（closed button 只显示类型名 + caret，菜单项才带 enabled/total 计数），
//!   右「立即更新订阅」（`refresh` 图标）；没有「类型」二字，也没有「共 N 条」之类小字。
//! - 列表项：无卡片底色/圆角/左右内边距，只有 `border-bottom` 分隔（`FilterLists/index.css`）；
//!   标题加粗 + 右侧开关；URL 单行省略；下面两个等宽半宽按钮（复制链接 / 在浏览器中打开）。
//! - 自定义列表的「删除」按钮 + 二次确认弹窗（2026-12-19 用户反馈「已经添加的没有删除功能」；
//!   原版只在「自定义」类型下才有删除，见 `index.tsx:242-268`），代理运行中禁用。
//!
//! 数据源：`ConfigStore::filter_lists()`（每 400ms 快照一次，见 `AppView`）。增删改都直接写
//! `ConfigStore`（同步、原子落盘），写成功后 push `Action::Refresh`；代理运行中同时 push
//! `Action::ReloadRules`——后端重建规则集并热替换（不重启代理、端口不变）。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{filter_type_label, note, Action, AppView, Message};
use crate::i18n::{tr, Lang};
use crate::backend::Backend;
use zen_core::config::{FilterList, FilterListType};

/// 原版按钮高度：Blueprint 默认按钮 30px（截图 02-filters.png 实测列表项按钮 y212..242）。
const BUTTON_H: f32 = 30.0;

/// 列表项上下内边距（原版 `.filter-lists__list { padding: 10px 0 }`）。
const ROW_PAD_Y: i8 = 10;

/// 原版数字健康类型对应的官方说明页（go-ref `FilterLists/index.tsx:20` 的 `NO_DOOMSCROLL_URL`）。
const NO_DOOMSCROLL_URL: &str =
    "https://github.com/irbis-sh/filter-lists/blob/master/no-doomscroll/readme.md";

/// 页面自绘图标（Blueprint 图标的廉价等价物：只用 `painter` 的线段/圆弧，避免引入图片资源）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Icon {
    /// `refresh`：立即更新订阅。
    Refresh,
    /// `duplicate`：复制链接。
    Copy,
    /// `globe-network`：在浏览器中打开。
    Globe,
    /// `help`：这是什么（过滤列表页）/ 规则页帮助。
    Help,
    /// `add`：添加过滤列表。
    Plus,
    /// `trash`：删除自定义订阅。
    Trash,
}

/// 过滤器页本地状态。
#[derive(Default)]
pub struct FiltersPage {
    /// 新增表单是否展开（原版在「自定义」类型下常显 `CreateFilterList`；这里折叠成一个
    /// 「+ 添加过滤列表」入口，点开才显示表单，避免默认视图出现原版没有的控件）。
    pub add_open: bool,
    pub new_name: String,
    pub new_url: String,
    pub new_trusted: bool,
    pub message: Option<Message>,
    /// 待确认删除的自定义订阅 URL（点「删除」后写入；确认窗确认后才真删）。
    pub pending_delete: Option<String>,
    /// 当前选中的列表类型（原版 `useState(FilterListType.GENERAL)`，
    /// 见 go-ref `FilterLists/index.tsx:43`）；没有「全部类型」项。
    pub type_filter: FilterListType,
}

impl FiltersPage {
    pub fn new() -> Self {
        Self::default()
    }

    fn clear_form(&mut self) {
        self.new_name.clear();
        self.new_url.clear();
        self.new_trusted = false;
    }
}

/// 7 个列表类型的固定顺序（原版 `Object.values(FilterListType)`，下拉项全列）。
fn all_types() -> [FilterListType; 7] {
    [
        FilterListType::General,
        FilterListType::Ads,
        FilterListType::Privacy,
        FilterListType::Malware,
        FilterListType::Regional,
        FilterListType::DigitalWellbeing,
        FilterListType::Custom,
    ]
}

/// 某个类型下的 (已启用数, 总数)：只用于下拉菜单项文案（原版 `index.tsx:52-60`）。
fn type_counts(view: &AppView, kind: &FilterListType) -> (usize, usize) {
    let mut enabled = 0;
    let mut total = 0;
    // 2026-12-13（用户令 m00641 ③ 追问）：计数必须与列表同源去重，否则"列表已去重、
    // 计数还是旧数"，用户看到的数量与实际不符。判据同渲染处：按 URL 去重、空 URL 不吞。
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for list in &view.config.filter.filter_lists {
        if &list.kind == kind {
            if !list.url.trim().is_empty() && !seen.insert(list.url.as_str()) {
                continue;
            }
            total += 1;
            if list.enabled {
                enabled += 1;
            }
        }
    }
    (enabled, total)
}

/// 校验用户输入的新列表：URL 必填，且只接受 http/https。
fn validate_new_list(lang: Lang, name: &str, url: &str) -> Result<(String, String), String> {
    let url = url.trim();
    if url.is_empty() {
        return Err(tr(lang, "URL 不能为空", "URL cannot be empty").to_string());
    }
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err(tr(
            lang,
            "URL 必须以 http:// 或 https:// 开头",
            "URL must start with http:// or https://",
        )
        .to_string());
    }
    let name = name.trim();
    let name = if name.is_empty() {
        // 名称留空时用 URL 兜底显示（配置里 name 只是展示字段，不影响拉取）
        url.to_string()
    } else {
        name.to_string()
    };
    Ok((name, url.to_string()))
}

/// 列表增删改后的生效动作与提示后缀。
///
/// 运行中：push `Action::ReloadRules` 让后端重建规则集热替换（`App::reload_rules`，
/// 不重启代理、端口不变）；`needs_download` 用于新增/导入的新列表——它们首次没有
/// 磁盘缓存，重载会触发后台下载，下载完成后才真正生效。
/// 未运行：只写配置，下次启动代理时生效（无需也不能重载）。
fn apply_list_change(
    lang: Lang,
    running: bool,
    needs_download: bool,
    ops: &mut Vec<Action>,
) -> &'static str {
    if !running {
        return tr(
            lang,
            "（代理未运行，下次启动生效）",
            " (proxy not running; takes effect on next start)",
        );
    }
    ops.push(Action::ReloadRules);
    if needs_download {
        tr(
            lang,
            "，已自动重载（新列表首次需联网下载，下载完成后生效）",
            ", reloaded automatically (new lists need an initial download and take effect once downloaded)",
        )
    } else {
        tr(
            lang,
            "，已自动重载规则（立即生效，无需重启代理）",
            ", rules reloaded automatically (effective immediately; no proxy restart needed)",
        )
    }
}

/// 解析导入/导出的文件路径：输入为空时用数据目录下的 `filter-lists.json`
/// （Go 用系统保存/打开对话框；本 GUI 无文件对话框依赖，改为固定落在自己的数据目录，
/// 界面上不再要求用户填路径——原版也没有路径输入框）。
fn transfer_file_path(input: &str) -> PathBuf {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        zen_core::paths::data_dir()
            .map(|d| d.join("filter-lists.json"))
            .unwrap_or_else(|_| PathBuf::from("filter-lists.json"))
    } else {
        PathBuf::from(trimmed)
    }
}

/// 写 JSON 到文件；父目录不存在时先建（只建用户显式给的路径的父目录）。
fn write_transfer_file(lang: Lang, path: &Path, data: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|e| {
                crate::trf!(lang, "创建目录 {} 失败：{}", "Failed to create directory {}: {}", parent.display(), e)
            })?;
        }
    }
    std::fs::write(path, data).map_err(|e| {
        crate::trf!(lang, "写文件 {} 失败：{}", "Failed to write file {}: {}", path.display(), e)
    })
}

// ---------------------------------------------------------------------------
// 自绘控件（只在本页使用；公共控件属 `ui/mod.rs`，不在本次改动范围内）
// ---------------------------------------------------------------------------

/// 画一个 14×14 的图标：只用到 `painter` 的线段/圆弧，颜色一律由调用方从色板取。
pub(super) fn paint_icon(
    painter: &egui::Painter,
    icon: Icon,
    center: egui::Pos2,
    color: egui::Color32,
) {
    let stroke = egui::Stroke::new(1.4, color);
    match icon {
        // refresh：3/4 圆弧 + 箭头（Blueprint `refresh` 图标的等价物）
        Icon::Refresh => {
            let r = 4.8;
            let mut points = Vec::with_capacity(26);
            for i in 0..=24 {
                let angle = (-40.0 + i as f32 * 290.0 / 24.0).to_radians();
                points.push(egui::pos2(
                    center.x + r * angle.cos(),
                    center.y + r * angle.sin(),
                ));
            }
            painter.add(egui::Shape::line(points, stroke));
            let start = egui::pos2(
                center.x + r * (-40.0f32).to_radians().cos(),
                center.y + r * (-40.0f32).to_radians().sin(),
            );
            painter.line_segment([start, egui::pos2(start.x - 3.4, start.y - 1.0)], stroke);
            painter.line_segment([start, egui::pos2(start.x + 1.4, start.y - 3.2)], stroke);
        }
        // duplicate：两张叠起来的纸
        Icon::Copy => {
            let back = egui::Rect::from_min_max(
                egui::pos2(center.x - 4.5, center.y - 5.0),
                egui::pos2(center.x + 3.0, center.y + 2.5),
            );
            let front = egui::Rect::from_min_max(
                egui::pos2(center.x - 2.5, center.y - 2.5),
                egui::pos2(center.x + 5.0, center.y + 5.0),
            );
            painter.rect_stroke(
                back,
                egui::CornerRadius::same(1),
                stroke,
                egui::StrokeKind::Middle,
            );
            painter.rect_stroke(
                front,
                egui::CornerRadius::same(1),
                stroke,
                egui::StrokeKind::Middle,
            );
        }
        // globe-network：圆 + 两条经线 + 赤道
        Icon::Globe => {
            let r = 5.0;
            painter.circle_stroke(center, r, stroke);
            let mut left = Vec::with_capacity(13);
            let mut right = Vec::with_capacity(13);
            for i in 0..=12 {
                let t = i as f32 / 12.0;
                let y = center.y - r + t * 2.0 * r;
                // 防御: 半径除法的浮点误差会让 1.0-dy*dy 出现 -1e-8，sqrt 得 NaN 后整条图标消失
                // ｜依据: 本处单位圆插值（cr。zen-gui/src/ui/filters.rs:230-236）
                // ｜移除: 改用 epaint 的 PathShape 圆弧后
                let dy = ((y - center.y) / r).clamp(-1.0, 1.0);
                let dx = r * 0.45 * (1.0 - dy * dy).max(0.0).sqrt();
                left.push(egui::pos2(center.x - dx, y));
                right.push(egui::pos2(center.x + dx, y));
            }
            painter.add(egui::Shape::line(left, stroke));
            painter.add(egui::Shape::line(right, stroke));
            painter.line_segment(
                [
                    egui::pos2(center.x - r, center.y),
                    egui::pos2(center.x + r, center.y),
                ],
                stroke,
            );
        }
        // help：圆圈里一个问号
        Icon::Help => {
            painter.circle_stroke(center, 5.2, stroke);
            painter.text(
                center + egui::vec2(0.0, 0.3),
                egui::Align2::CENTER_CENTER,
                "?",
                egui::FontId::proportional(9.5),
                color,
            );
        }
        // add：加号
        Icon::Plus => {
            painter.line_segment(
                [
                    egui::pos2(center.x - 4.0, center.y),
                    egui::pos2(center.x + 4.0, center.y),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    egui::pos2(center.x, center.y - 4.0),
                    egui::pos2(center.x, center.y + 4.0),
                ],
                stroke,
            );
        }
        // trash：垃圾桶（盖沿 + 桶身 + 两条竖线）
        Icon::Trash => {
            painter.line_segment(
                [egui::pos2(center.x - 5.0, center.y - 3.0), egui::pos2(center.x + 5.0, center.y - 3.0)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(center.x - 2.0, center.y - 3.0), egui::pos2(center.x - 1.2, center.y - 5.0)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(center.x + 2.0, center.y - 3.0), egui::pos2(center.x + 1.2, center.y - 5.0)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(center.x - 1.2, center.y - 5.0), egui::pos2(center.x + 1.2, center.y - 5.0)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(center.x - 4.0, center.y - 3.0), egui::pos2(center.x - 3.2, center.y + 5.0)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(center.x + 4.0, center.y - 3.0), egui::pos2(center.x + 3.2, center.y + 5.0)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(center.x - 3.2, center.y + 5.0), egui::pos2(center.x + 3.2, center.y + 5.0)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(center.x - 1.0, center.y - 0.5), egui::pos2(center.x - 0.7, center.y + 2.5)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(center.x + 1.0, center.y - 0.5), egui::pos2(center.x + 0.7, center.y + 2.5)],
                stroke,
            );
        }
    }
}

/// Blueprint 默认按钮（`Button`）等价物：纸面底 + 1px 边框 + 圆角 4、图标 muted + 文字，
/// 整块可点、hover 换底色并显示手型光标。`width <= 0` 时按内容宽度自适应。
pub(super) fn icon_button(
    ui: &mut egui::Ui,
    icon: Icon,
    label: &str,
    width: f32,
) -> egui::Response {
    let pal = crate::theme::palette_of(ui);
    let galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        egui::FontId::proportional(14.0),
        pal.button_text,
    );
    let icon_w = 14.0;
    let gap = 4.0;
    let content_w = icon_w + gap + galley.size().x;
    let w = if width > 0.0 {
        width
    } else {
        (content_w + 24.0).ceil()
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, BUTTON_H), egui::Sense::click());
    let fill = if resp.is_pointer_button_down_on() {
        pal.button_active
    } else if resp.hovered() {
        pal.button_hover
    } else {
        pal.button
    };
    let corner = egui::CornerRadius::same(crate::theme::RADIUS);
    let painter = ui.painter();
    painter.rect_filled(rect, corner, fill);
    painter.rect_stroke(
        rect,
        corner,
        egui::Stroke::new(1.0, pal.button_border),
        egui::StrokeKind::Inside,
    );
    let left = rect.center().x - content_w * 0.5;
    paint_icon(
        painter,
        icon,
        egui::pos2(left + icon_w * 0.5, rect.center().y),
        pal.muted,
    );
    painter.galley(
        egui::pos2(left + icon_w + gap, rect.center().y - galley.size().y * 0.5),
        galley,
        pal.button_text,
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

/// Blueprint `intent=primary fill` 按钮：蓝底白字、整块可点（原版「添加过滤列表」）。
fn primary_button(ui: &mut egui::Ui, icon: Icon, label: &str, width: f32) -> egui::Response {
    let pal = crate::theme::palette_of(ui);
    let white = egui::Color32::WHITE;
    let galley =
        ui.painter()
            .layout_no_wrap(label.to_owned(), egui::FontId::proportional(14.0), white);
    let icon_w = 14.0;
    let gap = 4.0;
    let content_w = icon_w + gap + galley.size().x;
    let w = if width > 0.0 {
        width
    } else {
        (content_w + 24.0).ceil()
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, BUTTON_H), egui::Sense::click());
    let fill = if resp.hovered() {
        pal.primary_edge
    } else {
        pal.primary
    };
    let corner = egui::CornerRadius::same(crate::theme::RADIUS);
    let painter = ui.painter();
    painter.rect_filled(rect, corner, fill);
    let left = rect.center().x - content_w * 0.5;
    paint_icon(
        painter,
        icon,
        egui::pos2(left + icon_w * 0.5, rect.center().y),
        white,
    );
    painter.galley(
        egui::pos2(left + icon_w + gap, rect.center().y - galley.size().y * 0.5),
        galley,
        white,
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

/// 危险操作按钮（原版自定义列表的「删除」：`Button intent="danger"`）：
/// 纸面底 + 危险色描边/文字/图标（浅/深主题都保证可读）；禁用时文字灰化、描边退回普通色。
fn danger_button(ui: &mut egui::Ui, icon: Icon, label: &str, width: f32) -> egui::Response {
    let pal = crate::theme::palette_of(ui);
    let enabled = ui.is_enabled();
    let fg = if enabled { pal.danger } else { pal.muted };
    let galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        egui::FontId::proportional(14.0),
        fg,
    );
    let icon_w = 14.0;
    let gap = 4.0;
    let content_w = icon_w + gap + galley.size().x;
    let w = if width > 0.0 {
        width
    } else {
        (content_w + 24.0).ceil()
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, BUTTON_H), egui::Sense::click());
    let fill = if !enabled {
        pal.button
    } else if resp.is_pointer_button_down_on() {
        pal.button_active
    } else if resp.hovered() {
        pal.button_hover
    } else {
        pal.button
    };
    let corner = egui::CornerRadius::same(crate::theme::RADIUS);
    let painter = ui.painter();
    painter.rect_filled(rect, corner, fill);
    painter.rect_stroke(
        rect,
        corner,
        egui::Stroke::new(
            1.0,
            if enabled { pal.danger } else { pal.button_border },
        ),
        egui::StrokeKind::Inside,
    );
    let left = rect.center().x - content_w * 0.5;
    paint_icon(
        painter,
        icon,
        egui::pos2(left + icon_w * 0.5, rect.center().y),
        fg,
    );
    painter.galley(
        egui::pos2(left + icon_w + gap, rect.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );
    if enabled && resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

// ---------------------------------------------------------------------------
// 页面
// ---------------------------------------------------------------------------

/// 渲染过滤器列表页。
pub fn show(
    ui: &mut egui::Ui,
    view: &AppView,
    page: &mut FiltersPage,
    ops: &mut Vec<Action>,
    backend: &Arc<dyn Backend>,
) {
    // 2026-12-11 对齐原版: 02-filters.png
    // 原版控件高 30（下拉/按钮实测 y111..139），列表项间距 8 由 CSS 给在项内，这里统一：
    ui.spacing_mut().interact_size.y = BUTTON_H;
    ui.spacing_mut().item_spacing = egui::vec2(8.0, 6.0);

    // 页面左右各 12：CentralPanel 自带 8（egui `Frame::central_panel` 的 inner_margin(8)）
    // + 12 = 原版两栏留白 20（截图 02-filters.png：下拉 x20..87、按钮右边 429）。
    egui::Frame::new()
        .inner_margin(egui::Margin {
            left: 12,
            right: 12,
            top: 6,
            bottom: 0,
        })
        .show(ui, |ui| {
            header(ui, view, page, ops, backend);

            if let Some(msg) = &page.message {
                ui.add_space(4.0);
                note(ui, msg);
            }

            ui.add_space(2.0);
            // 2026-12-13（用户令 m00641 ③）：列表页必须**按 URL 去重后渲染**。
            // 旧实现直接遍历配置里的原始数组，而引擎侧用的是 `filter_lists()`（内部已去重，
            // 见 crates/zen-core/src/config.rs:913-914）⇒ 配置里若有重复条目，界面上就出现
            // 两条一模一样的订阅地址，与实际生效的规则集不符。
            let mut lists: Vec<&FilterList> = Vec::new();
            let mut seen_urls: std::collections::HashSet<&str> = std::collections::HashSet::new();
            for l in view
                .config
                .filter
                .filter_lists
                .iter()
                .filter(|l| l.kind == page.type_filter)
            {
                // 空 URL 只可能是"粘贴后还没保存"的临时行，不该被去重吞掉。
                if l.url.trim().is_empty() || seen_urls.insert(l.url.as_str()) {
                    lists.push(l);
                }
            }
            super::scroll::area(
                ui,
                "filter_lists_scroll",
                super::scroll::Opts::default(),
                |ui| {
                    // 原版列表项首尾相接，只靠 border-bottom 分隔（没有项间距）
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for list in lists {
                        list_item(ui, list, view, page, ops, backend);
                    }
                    if page.type_filter == FilterListType::Custom {
                        add_filter_list_section(ui, view, page, ops, backend);
                    }
                });
        });
    delete_confirm_dialog(ui, view, page, ops, backend);
}

/// 顶部一行：左类型下拉，右「立即更新订阅」；自定义类型额外给「更多」（导入/导出），
/// 数字健康类型额外给「这是什么」。
///
/// 2026-12-11 对齐原版: 02-filters.png（下拉只显示当前类型名；右按钮＝刷新图标 + 立即更新订阅）
fn header(
    ui: &mut egui::Ui,
    view: &AppView,
    page: &mut FiltersPage,
    ops: &mut Vec<Action>,
    backend: &Arc<dyn Backend>,
) {
    ui.horizontal(|ui| {
        let mut selected = page.type_filter.clone();
        egui::ComboBox::from_id_salt("filter_type_select")
            .width(78.0)
            .selected_text(filter_type_label(view.lang, &page.type_filter))
            .show_ui(ui, |ui| {
                for kind in all_types() {
                    let (enabled, total) = type_counts(view, &kind);
                    // 菜单项文案＝类型名 + (enabled/total)（原版 `index.tsx:52-60` 的
                    // `.filter-lists__select-count`）
                    let label = format!(
                        "{}（{enabled}/{total}）",
                        filter_type_label(view.lang, &kind)
                    );
                    ui.selectable_value(&mut selected, kind.clone(), label);
                }
            });
        if selected != page.type_filter {
            page.type_filter = selected;
            // 切类型时收起新增表单，避免「添加」在别的类型下留一个悬空表单
            page.add_open = false;
            page.pending_delete = None;
        }

        // 原版只在「数字健康」类型显示「这是什么」（`index.tsx:101-110`）
        if page.type_filter == FilterListType::DigitalWellbeing
            && icon_button(ui, Icon::Help, tr(view.lang, "这是什么", "What is this?"), 0.0).clicked()
        {
            ops.push(Action::OpenLink(NO_DOOMSCROLL_URL.to_string()));
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // 2026-12-11 对齐原版: 02-filters.png（原「更新全部列表」改名并右对齐到下拉右侧）
            if icon_button(
                ui,
                Icon::Refresh,
                tr(view.lang, "立即更新订阅", "Refresh subscriptions now"),
                0.0,
            )
            .clicked()
            {
                // 原版走 `ForceRefreshFilterLists()`（忽略 TTL 强制重下 + 运行中重启代理应用新规则）。
                // 本移植后端没有 force-refresh 公开入口，这里退化为「重新解析 + 重载规则」。
                page.message = Some(Message::ok(tr(
                    view.lang,
                    "已请求重新载入订阅…",
                    "Reloading subscriptions…",
                )));
                ops.push(Action::ReloadRules);
            }
            // 原版「更多」（导入/导出）只在自定义类型显示（`index.tsx:112-123`）
            if page.type_filter == FilterListType::Custom {
                more_menu(ui, page, view, ops, backend);
            }
        });
    });
}

/// 「更多」菜单：原版 `Popover` + `Menu`，两项＝导出/导入自定义列表。
fn more_menu(
    ui: &mut egui::Ui,
    page: &mut FiltersPage,
    view: &AppView,
    ops: &mut Vec<Action>,
    backend: &Arc<dyn Backend>,
) {
    ui.menu_button(tr(view.lang, "更多", "More"), |ui| {
        let running = view.running();
        if ui
            .button(tr(view.lang, "导出", "Export"))
            .on_hover_text(tr(
                view.lang,
                "把自定义列表写成 JSON（对应 Go 的“导出自定义过滤器列表”）",
                "Write custom lists to JSON (same as the Go \"Export custom filter lists\")",
            ))
            .clicked()
        {
            match backend.config().export_custom_filter_lists() {
                Ok(json) => {
                    let path = transfer_file_path("");
                    match write_transfer_file(view.lang, &path, &json) {
                        Ok(()) => {
                            zen_core::zlog_info!("过滤器列表已导出到 {}", path.display());
                            page.message = Some(Message::ok(crate::trf!(view.lang, "已导出到 {}（{} 字节）", "Exported to {} ({} bytes)", path.display(), json.len())));
                        }
                        Err(e) => {
                            page.message = Some(Message::err(crate::trf!(view.lang, "导出失败：{}", "Export failed: {}", e)))
                        }
                    }
                }
                Err(e) => {
                    page.message = Some(Message::err(crate::trf!(view.lang, "导出失败：{}", "Export failed: {}", e)))
                }
            }
            ui.close();
        }
        if ui
            .add_enabled(!running, egui::Button::new(tr(view.lang, "导入", "Import")))
            .on_hover_text(tr(
                view.lang,
                "从 JSON 文件追加自定义列表；重复 URL 自动跳过",
                "Append custom lists from a JSON file; duplicate URLs are skipped automatically",
            ))
            .on_disabled_hover_text(tr(view.lang, "请停止代理以修改此设置", "Stop the proxy to change this setting"))
            .clicked()
        {
            let path = transfer_file_path("");
            match std::fs::read_to_string(&path) {
                Ok(json) => match backend.config().import_custom_filter_lists(&json) {
                    Ok(added) => {
                        zen_core::zlog_info!(
                            "过滤器列表已从 {} 导入 {} 条",
                            path.display(),
                            added
                        );
                        // 导入的是新列表：运行中重载后还需要后台下载，下载完才生效。
                        let tail = if added == 0 {
                            tr(
                                view.lang,
                                "重复 URL 已跳过，没有新增列表",
                                "Duplicate URLs were skipped; no new lists were added",
                            )
                            .to_string()
                        } else if view.running() {
                            ops.push(Action::ReloadRules);
                            tr(
                                view.lang,
                                "重复 URL 已跳过；已自动重载，新列表首次需联网下载，下载完成后生效",
                                "Duplicate URLs were skipped; reloaded automatically. New lists need an initial download and take effect once downloaded",
                            )
                            .to_string()
                        } else {
                            tr(
                                view.lang,
                                "重复 URL 已跳过；代理未运行，下次启动生效",
                                "Duplicate URLs were skipped; the proxy is not running, so changes take effect on next start",
                            )
                            .to_string()
                        };
                        page.message = Some(Message::ok(crate::trf!(view.lang, "已从 {} 导入 {} 条（{}）", "Imported from {}: {} lists added ({})", path.display(), added, tail)));
                        ops.push(Action::Refresh);
                    }
                    Err(e) => {
                        page.message = Some(Message::err(crate::trf!(view.lang, "导入失败：{}", "Import failed: {}", e)))
                    }
                },
                Err(e) => {
                    page.message = Some(Message::err(crate::trf!(view.lang, "读取 {} 失败：{}", "Failed to read {}: {}", path.display(), e)))
                }
            }
            ui.close();
        }
    });
}

/// 一个过滤列表项：标题 + 右侧开关、URL（单行省略）、两个等宽半宽按钮。
///
/// 2026-12-11 对齐原版: 02-filters.png（无卡片底/圆角/左右内边距，只有 border-bottom；
/// 按钮在 URL 下面两列等宽；不显示完整网址；没有删除按钮）
/// 2026-12-19：「自定义」类型在按钮下方多一个「删除」（运行中禁用，原版 `index.tsx:242-268`）。
fn list_item(
    ui: &mut egui::Ui,
    list: &FilterList,
    view: &AppView,
    page: &mut FiltersPage,
    ops: &mut Vec<Action>,
    backend: &Arc<dyn Backend>,
) {
    let pal = crate::theme::palette_of(ui);
    let inner = egui::Frame::new()
        .inner_margin(egui::Margin {
            left: 0,
            right: 0,
            top: ROW_PAD_Y,
            bottom: ROW_PAD_Y,
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            // 第一行：标题（加粗 14px）+ 最右开关（原版 Switch size=large）
            ui.horizontal(|ui| {
                // 开关列 34：原版实测 x387..421（宽≈34、高 20）
                // 防御: 窗口极窄时 (avail-42) 可为负，负宽度会让 Label 分配尺寸 panic
                // ｜依据: 02-filters.png 开关列实测 34px（zen-gui/src/ui/filters.rs:592）
                // ｜移除: 窗口最小宽度在 app.rs 锁定 ≥300 后
                let title_w = (ui.available_width() - 34.0 - 8.0).max(40.0);
                ui.add_sized(
                    [title_w, 20.0],
                    egui::Label::new(egui::RichText::new(&list.name).size(14.0).strong())
                        .truncate(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut on = list.enabled;
                    // 2026-12-13 用户需求（对齐 Go 原版）：代理运行中禁止改订阅（开关置灰）。
                    let running = view.running();
                    if ui
                        .add_enabled_ui(!running, |ui| super::switch(ui, &mut on))
                        .inner
                        .on_hover_text(tr(view.lang, "启用/禁用该列表", "Enable/disable this list"))
                        .on_disabled_hover_text(tr(view.lang, "请停止代理以修改此设置", "Stop the proxy to change this setting"))
                        .clicked()
                    {
                        match backend.config().toggle_filter_list(&list.url, on) {
                            Ok(()) => {
                                let suffix = apply_list_change(view.lang, view.running(), false, ops);
                                page.message = Some(Message::ok(crate::trf!(view.lang, "已{}：{}{}", "{}: {}{}", tr(
                                        view.lang,
                        if on {
                            tr(view.lang, "启用", "Enabled")
                        } else {
                            tr(view.lang, "禁用", "Disabled")
                        },
                                        if on { "Enabled" } else { "Disabled" }
                                    ), list.name, suffix)));
                                ops.push(Action::Refresh);
                            }
                            Err(e) => {
                                page.message = Some(Message::err(crate::trf!(view.lang, "切换过滤器失败：{}", "Failed to toggle filter list: {}", e)));
                            }
                        }
                    }
                });
            });

            // 受信任标记（原版 `<Tag intent="success">`，`index.tsx:195-199`）
            if list.trusted {
                ui.add_space(4.0);
                let success = crate::theme::palette_of(ui).success;
                egui::Frame::new()
                    .stroke(egui::Stroke::new(1.0, success))
                    .corner_radius(egui::CornerRadius::same(2))
                    .inner_margin(egui::Margin {
                        left: 6,
                        right: 6,
                        top: 1,
                        bottom: 1,
                    })
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new(tr(view.lang, "受信任", "Trusted")).small().color(success));
                    });
            }

            // 第二行：URL 单行省略（原版 `.filter-lists__list-url`：line-clamp 1 +
            // text-overflow ellipsis）。不给 tooltip、不显示完整网址。
            ui.add_space(4.0);
            ui.add(egui::Label::new(egui::RichText::new(&list.url).color(pal.muted)).truncate());

            // 第三行：两个等宽半宽按钮（原版 `.filter-lists__list-buttons { margin-top:10px;
            // gap:10px }`，每个 `width:100%`）
            ui.add_space(10.0);
            let gap = 10.0;
            // 防御: 窄窗下两按钮各分到 0 宽会无法点击（原版 CSS 也会挤成一条线，但这里保可点）
            // ｜依据: 02-filters.png 两按钮等宽、间隙 10（zen-gui/src/ui/filters.rs:648-652）
            // ｜移除: 窗口最小宽度锁定后
            let btn_w = ((ui.available_width() - gap) * 0.5).max(60.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                if icon_button(ui, Icon::Copy, tr(view.lang, "复制链接", "Copy link"), btn_w).clicked() {
                    ui.ctx().copy_text(list.url.clone());
                    page.message = Some(Message::ok(tr(
                        view.lang,
                        "已复制链接",
                        "Link copied to clipboard",
                    )));
                }
                if icon_button(ui, Icon::Globe, tr(view.lang, "在浏览器中打开", "Open in browser"), btn_w).clicked() {
                    ops.push(Action::OpenLink(list.url.clone()));
                }
            });

            // 2026-12-19 用户反馈「已经添加的没有删除功能」：只给「自定义」类型的每个订阅
            // 一个删除入口（原版 go-ref `index.tsx:242-268`；运行中禁用，与 Go 版一致）。
            // 点「删除」只挂起 URL，真正的删除在二次确认窗里进行。
            if list.kind == FilterListType::Custom {
                ui.add_space(10.0);
                let resp = ui
                    .add_enabled_ui(!view.running(), |ui| {
                        danger_button(ui, Icon::Trash, tr(view.lang, "删除", "Delete"), 0.0)
                    })
                    .inner
                    .on_hover_text(tr(
                        view.lang,
                        "删除该自定义订阅",
                        "Delete this custom subscription",
                    ))
                    .on_disabled_hover_text(tr(
                        view.lang,
                        "请停止代理以删除此过滤列表",
                        "Stop the proxy to delete this filter list",
                    ));
                if resp.clicked() {
                    page.pending_delete = Some(list.url.clone());
                }
            }
        });
    let rect = inner.response.rect;
    ui.painter().hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        egui::Stroke::new(1.0, pal.border),
    );
}

/// 「自定义」类型下的新增入口：折叠成「+ 添加过滤列表」按钮，点开显示内联表单
/// （URL / 名称 / 受信任 + 添加），提交走 `ConfigStore::add_filter_list` 真写配置。
///
/// 2026-12-11 对齐原版: 02-filters.png（原版 `CreateFilterList` 只在自定义类型渲染，
/// go-ref `index.tsx:140`；表单字段顺序与提交动作见 `CreateFilterList/index.tsx`）
fn add_filter_list_section(
    ui: &mut egui::Ui,
    view: &AppView,
    page: &mut FiltersPage,
    ops: &mut Vec<Action>,
    backend: &Arc<dyn Backend>,
) {
    ui.add_space(10.0);
    let full = ui.available_width();
    // 2026-12-13 用户需求（对齐 Go 原版）：代理运行中禁止新增订阅（按钮置灰 + 提示）。
    let running = view.running();
    if running {
        let _ = ui.add_enabled(
            false,
            egui::Button::new(tr(view.lang, "+ 添加过滤列表", "+ Add filter list"))
                .min_size(egui::vec2(full, 0.0)),
        );
        ui.label(
            egui::RichText::new(tr(
                view.lang,
                "请停止代理以修改此设置",
                "Stop the proxy to change this setting",
            ))
                .small()
                .color(crate::theme::palette_of(ui).muted),
        );
        return;
    }
    if primary_button(
        ui,
        Icon::Plus,
        tr(view.lang, "添加过滤列表", "Add filter list"),
        full,
    )
    .clicked()
    {
        page.add_open = !page.add_open;
    }
    if !page.add_open {
        return;
    }

    ui.add_space(8.0);
    ui.label(egui::RichText::new("URL").small());
    ui.add(
        egui::TextEdit::singleline(&mut page.new_url)
            .hint_text("https://example.com/filter-list.txt")
            .desired_width(f32::INFINITY),
    );
    ui.add_space(6.0);
    ui.label(egui::RichText::new(tr(view.lang, "名称", "Name")).small());
    ui.add(
        egui::TextEdit::singleline(&mut page.new_name)
            .hint_text(tr(
                view.lang,
                "可留空（默认用 URL）",
                "Optional (defaults to the URL)",
            ))
            .desired_width(f32::INFINITY),
    );
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let mut trusted = page.new_trusted;
        let _ = super::switch(ui, &mut trusted).on_hover_text(tr(
            view.lang,
            "受信任列表可使用 trusted- 脚本等强能力，恶意来源请勿开启。",
            "Trusted lists may use powerful features such as trusted- scripts; never enable this for untrusted sources.",
        ));
        page.new_trusted = trusted;
        ui.label(tr(view.lang, "受信任", "Trusted"));
    });
    ui.add_space(8.0);
    if primary_button(ui, Icon::Plus, tr(view.lang, "添加", "Add"), full).clicked() {
        match validate_new_list(view.lang, &page.new_name, &page.new_url) {
            Ok((name, url)) => {
                let list = FilterList {
                    name,
                    kind: FilterListType::Custom,
                    url,
                    enabled: true,
                    trusted: page.new_trusted,
                    locales: Vec::new(),
                };
                match backend.config().add_filter_list(list) {
                    Ok(()) => {
                        let suffix = apply_list_change(view.lang, view.running(), true, ops);
                        page.message = Some(Message::ok(crate::trf!(view.lang, "已添加自定义列表{}", "Custom filter list added{}", suffix)));
                        page.clear_form();
                        page.add_open = false;
                        ops.push(Action::Refresh);
                    }
                    Err(e) => {
                        page.message = Some(Message::err(crate::trf!(view.lang, "添加失败：{}", "Failed to add list: {}", e)));
                    }
                }
            }
            Err(e) => page.message = Some(Message::err(e)),
        }
    }
}

/// 删除自定义订阅的二次确认弹窗。
///
/// 2026-12-19 用户反馈「已经添加的没有删除功能」：点「删除」先把 URL 放进
/// `page.pending_delete`，确认窗点「确认删除」才真调 `ConfigStore::remove_filter_list`
/// （config.rs:2094-2100：update→save_locked 原子落盘、失败回滚）。
/// 取消/切类型/目标已不存在都不改配置；确认时若代理已在运行则拒删并报错（窗口不是真 modal，
/// 后台可能已点过启动——这是兜底防线，主防线是运行中禁用按钮）。
fn delete_confirm_dialog(
    ui: &mut egui::Ui,
    view: &AppView,
    page: &mut FiltersPage,
    ops: &mut Vec<Action>,
    backend: &Arc<dyn Backend>,
) {
    let Some(url) = page.pending_delete.clone() else {
        return;
    };
    // 防御: 确认窗打开期间配置可能被其它入口改动，待删 URL 已不在列表时不能再报「已删除」；依据: crates/zen-gui/src/ui/filters.rs:1015-1023｜移除: pending_delete 改为带列表版本号失效时
    let Some(list) = view.config.filter.filter_lists.iter().find(|l| l.url == url) else {
        page.pending_delete = None;
        return;
    };
    let mut decision: Option<bool> = None;
    egui::Window::new(tr(
        view.lang,
        "删除自定义订阅",
        "Delete custom subscription",
    ))
    .id(egui::Id::new("zen_filter_delete_confirm"))
    .collapsible(false)
    .resizable(false)
    .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
    .show(ui.ctx(), |ui| {
        ui.set_min_width(360.0);
        ui.label(crate::trf!(
            view.lang,
            "确定要删除自定义订阅「{}」吗？",
            "Delete the custom subscription \"{}\"?",
            list.name
        ));
        ui.add_space(6.0);
        ui.label(tr(
            view.lang,
            "删除后会从过滤器列表配置中移除该订阅，无法撤销；需要时可以重新添加相同 URL。",
            "This removes the subscription from the filter list configuration and cannot be undone; you can re-add the same URL later.",
        ));
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if ui
                .button(tr(view.lang, "确认删除", "Confirm delete"))
                .clicked()
            {
                decision = Some(true);
            }
            if ui.button(tr(view.lang, "取消", "Cancel")).clicked() {
                decision = Some(false);
            }
        });
    });
    match decision {
        // 防御: 确认窗不是真 modal，打开期间后台可能已启动代理；依据: crates/zen-gui/src/ui/filters.rs:1052-1058｜移除: 确认窗改成真 modal 且打开时能阻止启动操作后
        Some(true) if view.running() => {
            page.pending_delete = None;
            page.message = Some(Message::err(tr(
                view.lang,
                "请停止代理以删除此过滤列表",
                "Stop the proxy to delete this filter list",
            )));
        }
        Some(true) => match backend.config().remove_filter_list(&url) {
            Ok(()) => {
                page.pending_delete = None;
                let suffix = apply_list_change(view.lang, view.running(), false, ops);
                page.message = Some(Message::ok(crate::trf!(
                    view.lang,
                    "已删除自定义列表：{}{}",
                    "Custom filter list deleted: {}{}",
                    list.name,
                    suffix
                )));
                ops.push(Action::Refresh);
            }
            Err(e) => {
                page.pending_delete = None;
                page.message = Some(Message::err(crate::trf!(
                    view.lang,
                    "移除过滤列表失败：{}",
                    "Failed to remove filter list: {}",
                    e
                )));
            }
        },
        Some(false) => page.pending_delete = None,
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 自建临时配置（用户要求①）：`ConfigStore::load_from` 会带出 `default-config.json` 里的
    /// 默认订阅（含 Dan Pollock's hosts file）；测试**不依赖**这些条目——先全部删掉，
    /// 只保留测试自己 `add_filter_list` 造的列表，避免与默认配置同 URL 触发
    /// `config.rs` 的「already exists」重复校验。
    pub(super) fn fresh_config(dir: &std::path::Path) -> zen_core::config::ConfigStore {
        let config = zen_core::config::ConfigStore::load_from(dir).expect("load config");
        for list in config.filter_lists() {
            let _ = config.remove_filter_list(&list.url);
        }
        config
    }

    #[test]
    fn validate_new_list_rules() {
        assert!(validate_new_list(Lang::ZhCn, "", "").is_err());
        assert!(validate_new_list(Lang::ZhCn, "名字", "   ").is_err());
        assert!(validate_new_list(Lang::ZhCn, "名字", "ftp://x/list.txt").is_err());
        assert!(validate_new_list(Lang::ZhCn, "名字", "file:///c:/list.txt").is_err());

        let (name, url) =
            validate_new_list(Lang::ZhCn, " 我的列表 ", " https://example.test/list.txt ").unwrap();
        assert_eq!(name, "我的列表");
        assert_eq!(url, "https://example.test/list.txt");

        // 名称留空 → 用 URL 兜底（配置里 name 只是展示字段）
        let (name, _) = validate_new_list(Lang::ZhCn, "   ", "http://example.test/a.txt").unwrap();
        assert_eq!(name, "http://example.test/a.txt");

        // 大小写不敏感
        assert!(validate_new_list(Lang::ZhCn, "x", "HTTPS://example.test/a.txt").is_ok());
        // 非中文语种：官方词表无该校验句式 ⇒ 回退英文，不夹中文；zh-TW 回退简体中文
        let en_err = validate_new_list(Lang::EnUs, "", "").unwrap_err();
        assert_eq!(en_err, "URL cannot be empty");
        for lang in [Lang::DeDe, Lang::JaJp, Lang::RuRu, Lang::FrFr, Lang::HuHu, Lang::ZhTw] {
            let err = validate_new_list(lang, "", "").unwrap_err();
            assert!(!err.is_empty(), "{lang:?}");
            let has_cjk = err.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c));
            if lang == Lang::ZhTw {
                assert!(has_cjk, "zh-TW 应回退简体中文：{err}");
            } else {
                assert!(!has_cjk, "{lang:?} 不得夹中文：{err}");
            }
        }
    }

    /// 下拉项必须覆盖原版 7 个类型且默认「通用」（go-ref `FilterLists/index.tsx:43,52`）。
    #[test]
    fn type_menu_covers_all_seven_filter_types() {
        let kinds = all_types();
        assert_eq!(kinds.len(), 7);
        assert_eq!(kinds[0], FilterListType::General);
        assert_eq!(kinds[6], FilterListType::Custom);
        assert!(kinds.iter().all(|k| !filter_type_label(crate::i18n::Lang::ZhCn, k).is_empty()));
        assert_eq!(FiltersPage::new().type_filter, FilterListType::General);
        assert!(!FiltersPage::new().add_open, "新增表单默认收起");
    }

    #[test]
    fn add_toggle_remove_through_config_store() {
        let dir = zen_core::test_support::unique_dir("gui-filters");
        let config = std::sync::Arc::new(super::tests::fresh_config(&dir));
        let (name, url) =
            validate_new_list(Lang::ZhCn, "测试列表", "https://example.test/l.txt").unwrap();
        config
            .add_filter_list(zen_core::config::FilterList {
                name,
                kind: zen_core::config::FilterListType::Custom,
                url: url.clone(),
                enabled: true,
                trusted: false,
                locales: Vec::new(),
            })
            .expect("add");

        let found = config
            .filter_lists()
            .into_iter()
            .find(|l| l.url == url)
            .expect("刚添加的列表应存在");
        assert!(found.enabled);

        config.toggle_filter_list(&url, false).expect("toggle off");
        assert!(
            !config
                .filter_lists()
                .into_iter()
                .find(|l| l.url == url)
                .unwrap()
                .enabled
        );

        config.remove_filter_list(&url).expect("remove");
        assert!(config.filter_lists().iter().all(|l| l.url != url));
    }

    #[test]
    fn transfer_path_defaults_to_data_dir() {
        let p = transfer_file_path("   ");
        assert_eq!(p.file_name().and_then(|f| f.to_str()), Some("filter-lists.json"));
        match zen_core::paths::data_dir() {
            Ok(dir) => assert_eq!(p.parent(), Some(dir.as_path())),
            Err(_) => assert_eq!(p, PathBuf::from("filter-lists.json")),
        }

        let explicit = transfer_file_path(" C:\\tmp\\my-lists.json ");
        assert_eq!(explicit, PathBuf::from("C:\\tmp\\my-lists.json"));
    }

    #[test]
    fn export_import_roundtrip_through_file() {
        let dir = zen_core::test_support::unique_dir("gui-filters-transfer");
        let config = std::sync::Arc::new(super::tests::fresh_config(&dir));
        config
            .add_filter_list(zen_core::config::FilterList {
                name: "导出源".into(),
                kind: zen_core::config::FilterListType::Custom,
                url: "https://example.test/roundtrip.txt".into(),
                enabled: true,
                trusted: false,
                locales: Vec::new(),
            })
            .unwrap();
        let json = config.export_custom_filter_lists().unwrap();
        let path = dir.join("filter-lists.json");
        write_transfer_file(Lang::ZhCn, &path, &json).unwrap();
        let read_back = std::fs::read_to_string(&path).unwrap();
        assert_eq!(read_back, json);

        let target_dir = zen_core::test_support::unique_dir("gui-filters-import");
        let target = std::sync::Arc::new(zen_core::config::ConfigStore::load_from(&target_dir).unwrap());
        let added = target.import_custom_filter_lists(&read_back).unwrap();
        assert_eq!(added, 1);
        assert!(target
            .filter_lists()
            .iter()
            .any(|l| l.url == "https://example.test/roundtrip.txt"));
    }

    /// 列表增删改的生效动作：运行中一律 push ReloadRules（热替换、不重启代理）；
    /// 未运行时只写配置，绝不 push 重载（避免后端报"代理未启动"）。
    #[test]
    fn list_changes_reload_only_while_running() {
        let mut ops: Vec<Action> = Vec::new();
        let stopped = apply_list_change(Lang::ZhCn, false, false, &mut ops);
        assert!(ops.is_empty(), "未运行时不应触发重载");
        assert!(stopped.contains("下次启动生效"));

        let running = apply_list_change(Lang::ZhCn, true, false, &mut ops);
        assert_eq!(ops, vec![Action::ReloadRules], "运行中应触发一次热重载");
        assert!(running.contains("无需重启代理"));

        // 新增/导入的新列表：重载只让它进规则集，正文要等后台下载。
        let mut ops2: Vec<Action> = Vec::new();
        let download = apply_list_change(Lang::ZhCn, true, true, &mut ops2);
        assert_eq!(ops2, vec![Action::ReloadRules]);
        assert!(download.contains("下载完成后生效"));
        // 非中文语种：英文兜底（zh-TW 回退简体中文）
        let mut ops3: Vec<Action> = Vec::new();
        let en_stopped = apply_list_change(Lang::EnUs, false, true, &mut ops3);
        assert_eq!(en_stopped, " (proxy not running; takes effect on next start)");
        assert!(ops3.is_empty());
        for lang in [Lang::DeDe, Lang::JaJp, Lang::RuRu, Lang::FrFr, Lang::HuHu] {
            let text = apply_list_change(lang, false, false, &mut ops3);
            assert!(text.contains("next start"), "{lang:?}: {text}");
            assert!(!text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)), "{lang:?}: {text}");
        }
        assert!(apply_list_change(Lang::ZhTw, false, false, &mut ops3).contains("下次启动生效"));
    }

    /// 导出失败分支：目标路径是目录时 `write_transfer_file` 必须报错，不能静默吞掉。
    #[test]
    fn write_transfer_file_reports_error_on_bad_target() {
        let dir = zen_core::test_support::unique_dir("gui-filters-badtarget");
        std::fs::create_dir_all(&dir).unwrap();
        let err = write_transfer_file(Lang::ZhCn, &dir, "{}").expect_err("目录不能当文件写");
        assert!(!err.trim().is_empty(), "错误信息不能为空：{err}");
        let en = write_transfer_file(Lang::EnUs, &dir, "{}").expect_err("目录不能当文件写");
        assert!(!en.trim().is_empty());
        // 前缀必须是英文；后面的 OS 错误文本（如 Windows 的“拒绝访问。”）由系统按系统语言给出，
        // 不属于界面翻译层，测试只约束本模块生成的模板部分。
        assert!(en.starts_with("Failed to write file"), "英文前缀缺失：{en}");
        assert!(!en.contains("写文件"), "英文模板夹中文：{en}");
    }
}

/// 离屏渲染：从生产入口 `show()` 走真实 `ConfigStore` 快照，逐条比对原版截图/源码里的文案与控件集合。
/// 证据等级＝输入输出配对（渲染出的 `Shape::Text` 文本集合 vs 原版 `FilterLists/index.tsx` 文案）。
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

    /// 真实配置（`ConfigStore::load_from` + `add_filter_list` 真写盘）→ 生产入口 `show()` 离屏渲染。
    fn render(kind: FilterListType) -> (Vec<String>, Vec<Action>) {
        // 两个用例并行跑：目录名必须带类型，否则第二个用例会读到第一个写下的配置（URL 已存在）。
        let dir = zen_core::test_support::unique_dir(&format!("gui-filters-render-{kind:?}"));
        // 自建临时配置：不读默认订阅（见 `tests::fresh_config` 的说明）。
        let config = Arc::new(super::tests::fresh_config(&dir));
        config
            .add_filter_list(FilterList {
                name: "Dan Pollock's hosts file".into(),
                kind: FilterListType::General,
                // 默认配置自带 Dan Pollock 列表（同 URL 会撞「已存在」），这里用测试 URL。
                url: "https://example.test/general-hosts.txt".into(),
                enabled: true,
                trusted: false,
                locales: Vec::new(),
            })
            .unwrap();
        config
            .add_filter_list(FilterList {
                name: "我的自定义列表".into(),
                kind: FilterListType::Custom,
                url: "https://example.test/custom.txt".into(),
                enabled: true,
                trusted: true,
                locales: Vec::new(),
            })
            .unwrap();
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
        let mut page = FiltersPage::new();
        page.type_filter = kind;
        let mut ops: Vec<Action> = Vec::new();
        let backend = Arc::new(crate::backend::MockBackend::new(config));
        let be: Arc<dyn Backend> = backend;
        let ctx = egui::Context::default();
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(450.0, 4000.0),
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
        (texts, ops)
    }

    fn has(texts: &[String], needle: &str) -> bool {
        texts.iter().any(|t| t.contains(needle))
    }

    /// 用户第 3/6/7 条：通用列表页只留原版文案；旧名字与旧小字全消失；无删除按钮。
    #[test]
    fn general_view_matches_go_original() {
        let (texts, ops) = render(FilterListType::General);
        // 原版文案（go-ref `FilterLists/index.tsx:52,64-104` + zh-CN.json）
        for needle in [
            "通用",
            "立即更新订阅",
            "Dan Pollock's hosts file",
            "https://example.test/general-hosts.txt",
            "复制链接",
            "在浏览器中打开",
        ] {
            assert!(has(&texts, needle), "缺少原版文案「{needle}」：{texts:?}");
        }
        // 更新全部列表（旧名）/ 共 N 条+类型说明（原版没有的小字）/ 删除（原版也没有）
        // / 受信任（非 trusted 列表不显示）/ 新增入口（仅自定义类型）
        for gone in [
            "更新全部列表",
            "共 ",
            "类型",
            "删除",
            "受信任",
            "添加过滤列表",
        ] {
            assert!(!has(&texts, gone), "不应再出现「{gone}」：{texts:?}");
        }
        assert!(ops.is_empty(), "未交互不应产生动作：{ops:?}");
    }

    /// 用户第 8 条：只有「自定义列表」才出现「+ 添加过滤列表」入口（原版 CreateFilterList 同款）；
    /// 2026-12-19 用户反馈已添加的自定义订阅删不掉 → 自定义条目下必须有「删除」入口。
    #[test]
    fn custom_view_shows_add_and_delete_entries_only_here() {
        let (texts, ops) = render(FilterListType::Custom);
        for needle in [
            "添加过滤列表",
            "我的自定义列表",
            "受信任",
            "复制链接",
            "在浏览器中打开",
            "删除",
        ] {
            assert!(has(&texts, needle), "自定义类型缺少「{needle}」：{texts:?}");
        }
        assert!(!has(&texts, "通用"), "只显示当前类型名：{texts:?}");
        // 未点删除前一帧不得弹确认窗、不得自己改配置
        assert!(!has(&texts, "确认删除"), "未点删除不应出现确认窗：{texts:?}");
        assert!(ops.is_empty(), "未交互不应产生动作：{ops:?}");
    }

    // ------------------------------------------------------------------
    // 删除入口的离屏点击链（2026-12-19 用户反馈「已经添加的没有删除功能」）
    // 用 egui RawInput 事件走真实 show() 入口，不碰系统鼠标（项目 AGENTS.md 禁合成鼠标点击）。
    // ------------------------------------------------------------------

    struct Frame {
        texts: Vec<String>,
        /// 文字 → 该文字绘制矩形中心（用于离屏点击）
        centers: Vec<(String, egui::Pos2)>,
    }

    fn collect_frame(shape: &egui::Shape, out: &mut Frame) {
        match shape {
            egui::Shape::Text(t) => {
                let text = t.galley.job.text.clone();
                let rect = egui::Rect::from_min_size(t.pos, t.galley.size());
                out.centers.push((text.clone(), rect.center()));
                out.texts.push(text);
            }
            egui::Shape::Vec(v) => {
                for s in v {
                    collect_frame(s, out);
                }
            }
            _ => {}
        }
    }

    /// 跑一帧并喂事件（离屏：不碰任何系统鼠标/键盘）。
    fn frame_at(
        ctx: &egui::Context,
        view: &AppView,
        page: &mut FiltersPage,
        ops: &mut Vec<Action>,
        be: &Arc<dyn Backend>,
        events: Vec<egui::Event>,
    ) -> Frame {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(450.0, 4000.0),
            )),
            events,
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |ui| {
            show(ui, view, page, ops, be);
        });
        // 防御: 离屏测试没有渲染器消费纹理增量，epaint 在 Drop 时要求其为空
        // ｜依据: epaint-0.38.0/src/textures.rs:335-343｜移除: 接真实渲染器时删掉
        out.textures_delta.clear();
        let mut frame = Frame {
            texts: Vec::new(),
            centers: Vec::new(),
        };
        for clipped in &out.shapes {
            collect_frame(&clipped.shape, &mut frame);
        }
        frame
    }

    fn center_of(frame: &Frame, needle: &str) -> egui::Pos2 {
        frame
            .centers
            .iter()
            .find(|(t, _)| t == needle)
            .or_else(|| frame.centers.iter().find(|(t, _)| t.contains(needle)))
            .map(|(_, p)| *p)
            .unwrap_or_else(|| panic!("本帧文字里找不到「{needle}」：{:?}", frame.texts))
    }

    /// 离屏点击：先移入指针、再按下、再抬起，返回抬起那一帧。
    fn click_at(
        ctx: &egui::Context,
        view: &AppView,
        page: &mut FiltersPage,
        ops: &mut Vec<Action>,
        be: &Arc<dyn Backend>,
        pos: egui::Pos2,
    ) -> Frame {
        let _ = frame_at(ctx, view, page, ops, be, vec![egui::Event::PointerMoved(pos)]);
        let press = egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::default(),
        };
        let _ = frame_at(ctx, view, page, ops, be, vec![press]);
        let release = egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::default(),
        };
        frame_at(ctx, view, page, ops, be, vec![release])
    }

    fn view_of(config: &Arc<ConfigStore>, running: bool) -> AppView {
        AppView {
            snap: zen_core::stats::StatsSnapshot {
                running,
                ..Default::default()
            },
            port: None,
            backend_kind: "mock",
            config: config.snapshot(),
            lang: Lang::ZhCn,
            log_lines: Vec::new(),
            requests: Vec::new(),
            fonts_ok: true,
            list_update: None,
            sync: None,
        }
    }

    /// 真实 ConfigStore（落盘）+ 1 条自定义订阅。
    fn custom_config(tag: &str) -> (Arc<ConfigStore>, String, PathBuf) {
        let dir = zen_core::test_support::unique_dir(tag);
        let config = Arc::new(super::tests::fresh_config(&dir));
        let url = "https://example.test/custom-delete.txt".to_string();
        config
            .add_filter_list(FilterList {
                name: "待删自定义订阅".into(),
                kind: FilterListType::Custom,
                url: url.clone(),
                enabled: true,
                trusted: false,
                locales: Vec::new(),
            })
            .unwrap();
        (config, url, dir)
    }

    /// 自定义列表点「删除」→ 弹确认窗 → 点「确认删除」→ 内存与磁盘的 config 都不再有该 URL。
    #[test]
    fn custom_delete_click_through_confirm_removes_and_persists() {
        let (config, url, dir) = custom_config("gui-filters-delete-happy");
        let backend = Arc::new(crate::backend::MockBackend::new(config.clone()));
        let be: Arc<dyn Backend> = backend;
        let mut page = FiltersPage::new();
        page.type_filter = FilterListType::Custom;
        let view = view_of(&config, false);
        let ctx = egui::Context::default();
        let mut ops: Vec<Action> = Vec::new();

        let first = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        assert!(
            first.texts.iter().any(|t| t == "删除"),
            "自定义条目缺少「删除」按钮：{:?}",
            first.texts
        );
        let pos = center_of(&first, "删除");
        let _ = click_at(&ctx, &view, &mut page, &mut ops, &be, pos);
        assert_eq!(
            page.pending_delete.as_deref(),
            Some(url.as_str()),
            "点「删除」应先把该 URL 挂起待确认"
        );
        assert!(
            config.filter_lists().iter().any(|l| l.url == url),
            "确认前不得改配置"
        );
        assert!(ops.is_empty(), "确认前不得产生动作：{ops:?}");

        // egui Window 的首帧只登记 Area，正文在下一帧才排出来
        let dialog = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        assert!(
            dialog.texts.iter().any(|t| t.contains("删除自定义订阅")),
            "点「删除」应弹出确认窗：{:?}",
            dialog.texts
        );
        assert!(
            dialog.texts.iter().any(|t| t.contains("确认删除")),
            "确认窗应带「确认删除」按钮：{:?}",
            dialog.texts
        );
        assert!(
            config.filter_lists().iter().any(|l| l.url == url),
            "弹确认窗不得改配置"
        );
        assert!(ops.is_empty(), "弹确认窗不得产生动作：{ops:?}");
        let confirm_pos = center_of(&dialog, "确认删除");
        let _ = click_at(&ctx, &view, &mut page, &mut ops, &be, confirm_pos);
        assert!(page.pending_delete.is_none(), "确认删除后确认窗必须收起");
        assert!(
            config.filter_lists().iter().all(|l| l.url != url),
            "确认删除后内存配置应已移除该订阅"
        );
        let reread = ConfigStore::load_from(&dir).expect("reload config");
        assert!(
            reread.filter_lists().iter().all(|l| l.url != url),
            "落盘 config.json 重读不应再有该订阅"
        );
        assert_eq!(ops, vec![Action::Refresh], "成功删除后应请求刷新视图快照");
        let msg = page.message.as_ref().expect("应有结果提示");
        assert!(msg.ok, "删除成功应为 ok 提示：{}", msg.text);
        assert!(msg.text.contains("已删除自定义列表"), "提示：{}", msg.text);
        assert!(msg.text.contains("代理未运行"), "提示：{}", msg.text);
    }

    /// 弹确认窗后点「取消」：订阅保留、不产生任何动作、确认窗收起。
    #[test]
    fn custom_delete_cancel_keeps_subscription() {
        let (config, url, _dir) = custom_config("gui-filters-delete-cancel");
        let backend = Arc::new(crate::backend::MockBackend::new(config.clone()));
        let be: Arc<dyn Backend> = backend;
        let mut page = FiltersPage::new();
        page.type_filter = FilterListType::Custom;
        let view = view_of(&config, false);
        let ctx = egui::Context::default();
        let mut ops: Vec<Action> = Vec::new();

        let first = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        let pos = center_of(&first, "删除");
        let _ = click_at(&ctx, &view, &mut page, &mut ops, &be, pos);
        assert_eq!(page.pending_delete.as_deref(), Some(url.as_str()));
        let dialog = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        let cancel_pos = center_of(&dialog, "取消");
        let _ = click_at(&ctx, &view, &mut page, &mut ops, &be, cancel_pos);
        assert!(page.pending_delete.is_none(), "取消后确认窗必须收起");
        assert!(
            config.filter_lists().iter().any(|l| l.url == url),
            "取消后订阅必须保留"
        );
        assert!(ops.is_empty(), "取消不得触发任何动作：{ops:?}");
        assert!(page.message.is_none(), "取消不应报成功：{:?}", page.message);
    }

    /// 代理运行中：「删除」按钮禁用，点了不挂起、不弹窗、不改配置（与 Go 原版一致）。
    #[test]
    fn running_custom_delete_button_is_disabled() {
        let (config, url, _dir) = custom_config("gui-filters-delete-running");
        let backend = Arc::new(crate::backend::MockBackend::new(config.clone()));
        let be: Arc<dyn Backend> = backend;
        let mut page = FiltersPage::new();
        page.type_filter = FilterListType::Custom;
        let view = view_of(&config, true);
        let ctx = egui::Context::default();
        let mut ops: Vec<Action> = Vec::new();

        let first = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        assert!(
            first.texts.iter().any(|t| t == "删除"),
            "运行中仍显示删除按钮（禁用态）：{:?}",
            first.texts
        );
        let pos = center_of(&first, "删除");
        let after = click_at(&ctx, &view, &mut page, &mut ops, &be, pos);
        assert!(page.pending_delete.is_none(), "运行中点击不应进入确认");
        assert!(
            !after.texts.iter().any(|t| t.contains("确认删除")),
            "运行中不得弹出确认窗：{:?}",
            after.texts
        );
        assert!(
            config.filter_lists().iter().any(|l| l.url == url),
            "运行中不得改配置"
        );
        assert!(ops.is_empty(), "运行中不得产生动作：{ops:?}");
    }

    /// 失败路径①：确认窗打开后代理转为运行中 → 确认时拒删、保留订阅、不产生动作。
    /// 失败路径②：落盘失败（临时文件名被目录占住）→ 报错原文给用户、配置回滚、不请求刷新；
    /// 解除阻塞后重试同一流程能删成功（不留半锁死状态）。
    #[test]
    fn delete_failure_paths_report_and_keep_subscription() {
        // ① 确认窗打开后 running 变为 true（真实场景：窗口不挡后台「启动」按钮）
        let (config, url, _dir) = custom_config("gui-filters-delete-race");
        let backend = Arc::new(crate::backend::MockBackend::new(config.clone()));
        let be: Arc<dyn Backend> = backend;
        let mut page = FiltersPage::new();
        page.type_filter = FilterListType::Custom;
        let ctx = egui::Context::default();
        let mut ops: Vec<Action> = Vec::new();
        let stopped = view_of(&config, false);
        let first = frame_at(&ctx, &stopped, &mut page, &mut ops, &be, Vec::new());
        let pos = center_of(&first, "删除");
        let _ = click_at(&ctx, &stopped, &mut page, &mut ops, &be, pos);
        assert_eq!(page.pending_delete.as_deref(), Some(url.as_str()));
        let running = view_of(&config, true);
        let dialog = frame_at(&ctx, &running, &mut page, &mut ops, &be, Vec::new());
        let confirm = center_of(&dialog, "确认删除");
        let _ = click_at(&ctx, &running, &mut page, &mut ops, &be, confirm);
        let msg = page.message.as_ref().expect("运行中确认应给错误提示");
        assert!(!msg.ok, "运行中确认应为错误提示：{}", msg.text);
        assert!(
            msg.text.contains("请停止代理以删除此过滤列表"),
            "提示：{}",
            msg.text
        );
        assert!(page.pending_delete.is_none(), "拒删后确认窗必须收起");
        assert!(
            config.filter_lists().iter().any(|l| l.url == url),
            "运行中拒删必须保留订阅"
        );
        assert!(ops.is_empty(), "运行中拒删不得产生动作：{ops:?}");

        // ② 落盘失败：用空目录占住 config.json.tmp，save_locked 的写入必失败
        let (config, url, dir) = custom_config("gui-filters-delete-savefail");
        let backend = Arc::new(crate::backend::MockBackend::new(config.clone()));
        let be: Arc<dyn Backend> = backend;
        let mut page = FiltersPage::new();
        page.type_filter = FilterListType::Custom;
        let ctx = egui::Context::default();
        let mut ops: Vec<Action> = Vec::new();
        let view = view_of(&config, false);
        let first = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        let pos = center_of(&first, "删除");
        let _ = click_at(&ctx, &view, &mut page, &mut ops, &be, pos);
        let dialog = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        let confirm = center_of(&dialog, "确认删除");
        let blocker = dir.join("config.json.tmp");
        std::fs::create_dir(&blocker).expect("create save blocker dir");
        let _ = click_at(&ctx, &view, &mut page, &mut ops, &be, confirm);
        std::fs::remove_dir(&blocker).expect("remove save blocker dir");
        let msg = page.message.as_ref().expect("落盘失败应给错误提示");
        assert!(!msg.ok, "落盘失败应为错误提示：{}", msg.text);
        assert!(
            msg.text.contains("移除过滤列表失败"),
            "落盘失败应提示原因：{}",
            msg.text
        );
        assert!(page.pending_delete.is_none(), "失败后确认窗必须收起");
        assert!(
            config.filter_lists().iter().any(|l| l.url == url),
            "落盘失败必须回滚内存改动"
        );
        let reread = ConfigStore::load_from(&dir).expect("reload config");
        assert!(
            reread.filter_lists().iter().any(|l| l.url == url),
            "磁盘上的订阅不得丢"
        );
        assert!(ops.is_empty(), "失败不得请求刷新：{ops:?}");

        // 解除阻塞后重试：必须能删成功
        let again = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        let pos = center_of(&again, "删除");
        let _ = click_at(&ctx, &view, &mut page, &mut ops, &be, pos);
        assert_eq!(
            page.pending_delete.as_deref(),
            Some(url.as_str()),
            "失败后页状态应可重试"
        );
        let dialog = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        let confirm = center_of(&dialog, "确认删除");
        let _ = click_at(&ctx, &view, &mut page, &mut ops, &be, confirm);
        assert!(
            config.filter_lists().iter().all(|l| l.url != url),
            "解除阻塞后重试应删除成功"
        );
        assert_eq!(ops, vec![Action::Refresh], "重试成功后应请求刷新");
    }

    /// 边界：特殊字符（U+2028/U+2029/U+0085/引号）的订阅名、多条自定义订阅只删所选一条、
    /// 删空后界面不再有「删除」入口但仍保留添加入口。
    #[test]
    fn delete_boundary_special_names_multiple_and_empty_state() {
        let dir = zen_core::test_support::unique_dir("gui-filters-delete-boundary");
        let config = Arc::new(super::tests::fresh_config(&dir));
        let url_a = "https://example.test/special-a.txt?x=1&y=2".to_string();
        let url_b = "https://example.test/special-b.txt".to_string();
        for (name, url) in [
            (
                "特殊\u{2028}行\u{2029}段\u{0085}「名」".to_string(),
                url_a.clone(),
            ),
            ("第二条".to_string(), url_b.clone()),
        ] {
            config
                .add_filter_list(FilterList {
                    name,
                    kind: FilterListType::Custom,
                    url,
                    enabled: true,
                    trusted: false,
                    locales: Vec::new(),
                })
                .expect("add custom list");
        }
        let backend = Arc::new(crate::backend::MockBackend::new(config.clone()));
        let be: Arc<dyn Backend> = backend;
        let mut page = FiltersPage::new();
        page.type_filter = FilterListType::Custom;
        let ctx = egui::Context::default();
        let mut ops: Vec<Action> = Vec::new();
        let view = view_of(&config, false);
        let first = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        let delete_count = first.texts.iter().filter(|t| t.as_str() == "删除").count();
        assert_eq!(
            delete_count, 2,
            "两条自定义订阅应各有一个删除入口：{:?}",
            first.texts
        );
        let pos = center_of(&first, "删除");
        let _ = click_at(&ctx, &view, &mut page, &mut ops, &be, pos);
        assert_eq!(
            page.pending_delete.as_deref(),
            Some(url_a.as_str()),
            "第一个删除入口对应第一条（含特殊字符名）"
        );
        let dialog = frame_at(&ctx, &view, &mut page, &mut ops, &be, Vec::new());
        assert!(
            dialog.texts.iter().any(|t| t.contains("特殊")),
            "确认窗应显示含特殊字符的订阅名：{:?}",
            dialog.texts
        );
        let confirm = center_of(&dialog, "确认删除");
        let _ = click_at(&ctx, &view, &mut page, &mut ops, &be, confirm);
        assert!(page.pending_delete.is_none(), "删除后确认窗应收起");
        assert!(
            config.filter_lists().iter().all(|l| l.url != url_a),
            "选中的 URL 必须已删除"
        );
        assert!(
            config.filter_lists().iter().any(|l| l.url == url_b),
            "未选中的自定义订阅必须保留"
        );
        assert_eq!(ops, vec![Action::Refresh], "删除成功应请求刷新");

        // 刷新后的快照（真实 App 里由 Action::Refresh → refresh() 得到）：再删剩下的那条
        let view2 = view_of(&config, false);
        ops.clear();
        let second = frame_at(&ctx, &view2, &mut page, &mut ops, &be, Vec::new());
        let pos = center_of(&second, "删除");
        let _ = click_at(&ctx, &view2, &mut page, &mut ops, &be, pos);
        assert_eq!(page.pending_delete.as_deref(), Some(url_b.as_str()));
        let dialog = frame_at(&ctx, &view2, &mut page, &mut ops, &be, Vec::new());
        let confirm = center_of(&dialog, "确认删除");
        let _ = click_at(&ctx, &view2, &mut page, &mut ops, &be, confirm);
        assert!(
            config.filter_lists().is_empty(),
            "两条都删后配置里不应再有自定义订阅"
        );

        // 空列表边界：没有「删除」入口，添加入口还在（不会越界/崩溃）
        let view3 = view_of(&config, false);
        let empty = frame_at(&ctx, &view3, &mut page, &mut ops, &be, Vec::new());
        assert!(
            !empty.texts.iter().any(|t| t == "删除"),
            "没有自定义订阅时不应有删除入口：{:?}",
            empty.texts
        );
        assert!(
            empty.texts.iter().any(|t| t.contains("添加过滤列表")),
            "空列表仍应保留添加入口：{:?}",
            empty.texts
        );
    }
}
