//! 竖向滚动区＋原生样式箭头（2026-12-13 用户令：滚动条要和原版一致）。
//!
//! 原版（Go 前端）**没有任何滚动条 CSS**（`grep scrollbar` 于 `zen-desktop\frontend\src` 0 命中），
//! 全是 WebView2/Chromium 原生条：贴客户区右缘、宽 15px、槽 `#fcfcfc`/`#2c2c2c`、
//! 手柄 9px（左右各内缩 3px）、上下各有 15×15 的三角按钮（三角 9×7）。
//! 依据: Go 实测图 `zen-plus-rs\测试临时\ui-authority-20261211\05-settings-bottom.png`
//!       （条带 x=427..441；上三角 y=115..121、下三角 y=611..617，中心 x=434）。
//!
//! egui 的实心条只画一条槽＋手柄，没有按钮，也不会把两端让出来。这里：
//! ① `theme.rs::tune_scroll` 把条设成 `bar_width 9 + inner 3 + outer 3 = 15`；
//! ② 本模块在 `show` 之后把两侧 3px、上下 15px 补成槽色，并画三角、接点击/按住连发；
//! ③ 用 `scroll_bar_rect` 把 egui 的槽与点击区限制在中间段（两端 15px 归按钮，互不重叠）。
//!
//! 点箭头改偏移：`State::offset` 是私有字段、没有 setter，只能「下一帧单帧」用
//! `ScrollArea::vertical_scroll_offset` 传入（`scroll_area.rs:822-823` 在滚轮之前执行，
//! 所以滚轮增量仍会叠加；若每帧都传，滚轮会被每帧重置而滚不动）。
use egui::{pos2, vec2, CornerRadius, Rect, Sense, Shape, Stroke, Ui};
use std::time::Duration;

/// 条带宽（＝箭头方块边长）。Go 实测 15px。
pub const STRIP_W: f32 = 15.0;
/// 手柄左右内缩，与 `theme.rs::tune_scroll` 的 `bar_inner_margin`/`bar_outer_margin` 对齐。
const GUTTER: f32 = 3.0;
/// 单击箭头一步的像素（Chromium 每步约 40px）。
const STEP: f32 = 40.0;
/// 按住 0.4s 后每 60ms 连发一次（原生按住箭头会持续滚）。
const HOLD_DELAY: f64 = 0.40;
const HOLD_RATE: f64 = 0.06;
/// 三角：宽 9、高 7（实测 bbox）。
const TRI_W: f32 = 9.0;
const TRI_H: f32 = 7.0;

/// 滚动区参数。`Default` = 不限高、不贴底（与 `ScrollArea::vertical()` 默认一致）。
#[derive(Clone, Copy, Debug, Default)]
pub struct Opts {
    pub max_height: Option<f32>,
    pub stick_to_bottom: bool,
}

/// 中间段轨道（`scroll_bar_rect` 的目标）：可用区右缘 15px、上下各让出 15px 给箭头按钮。
/// 高度不知道时就按 `max_height` 截断；退化成负值时返回空矩形（调用方据此跳过）。
fn track_from_avail(avail: Rect, max_height: Option<f32>) -> Rect {
    let h = max_height.unwrap_or_else(|| avail.height()).min(avail.height());
    Rect::from_min_max(
        pos2(avail.right() - STRIP_W, avail.top() + STRIP_W),
        pos2(avail.right(), avail.top() + h - STRIP_W),
    )
}

/// 内容视图矩形右侧那 15px 条带（`inner_rect` 的右缘就是条带左缘）。
fn strip_of(inner: Rect) -> Rect {
    Rect::from_min_max(
        pos2(inner.right(), inner.top()),
        pos2(inner.right() + STRIP_W, inner.bottom()),
    )
}

/// 是否需要画条：内容高出视口 1px 以上才画（Chromium `overflow:auto` 同口径）。
fn should_paint(content_h: f32, view_h: f32) -> bool {
    content_h - view_h > 0.5
}

/// 箭头步进后把偏移夹回 `0..=max`，避免一帧越界回弹。
fn clamp_offset(off: f32, delta: f32, max: f32) -> f32 {
    (off + delta).clamp(0.0, max.max(0.0))
}

/// 竖向滚动区：等价 `ScrollArea::vertical()`，额外画原生箭头。
pub fn area<R>(
    ui: &mut Ui,
    id_salt: &str,
    opts: Opts,
    add: impl FnOnce(&mut Ui) -> R,
) -> egui::scroll_area::ScrollAreaOutput<R> {
    // 条带先按「可用区域」估：`scroll_bar_rect` 必须在 show 之前给，纵向范围用 max_height 截断。
    let avail = ui.available_rect_before_wrap();
    let track = track_from_avail(avail, opts.max_height);

    let pending_id = ui.make_persistent_id((id_salt, "pending_offset"));
    let pending: Option<f32> = ui.ctx().data_mut(|d| d.remove_temp(pending_id));

    let mut sa = egui::ScrollArea::vertical()
        .id_salt(id_salt)
        .auto_shrink([false, false])
        .stick_to_bottom(opts.stick_to_bottom);
    if let Some(mh) = opts.max_height {
        sa = sa.max_height(mh);
    }
    if track.height() > 1.0 {
        sa = sa.scroll_bar_rect(track);
    }
    if let Some(t) = pending {
        sa = sa.vertical_scroll_offset(t);
        // 贴底吸附会在同帧把 offset 拽回底部（`scroll_area.rs:1425-1428`），点箭头这帧先关掉。
        sa = sa.stick_to_bottom(false);
    }
    let out = sa.show(ui, add);

    paint(ui, id_salt, &out);
    out
}

/// 在条带两端补槽色与三角，并把点击接到滚动偏移上。
fn paint<R>(ui: &mut Ui, id_salt: &str, out: &egui::scroll_area::ScrollAreaOutput<R>) {
    if !should_paint(out.content_size.y, out.inner_rect.height()) {
        return;
    }
    let max = (out.content_size.y - out.inner_rect.height()).max(0.0);
    let strip = strip_of(out.inner_rect);
    let up = Rect::from_min_size(strip.min, vec2(STRIP_W, STRIP_W));
    let down = Rect::from_min_size(
        pos2(strip.left(), strip.bottom() - STRIP_W),
        vec2(STRIP_W, STRIP_W),
    );
    let left = Rect::from_min_max(strip.min, pos2(strip.left() + GUTTER, strip.bottom()));
    let right = Rect::from_min_max(
        pos2(strip.right() - GUTTER, strip.top()),
        strip.max,
    );

    let up_resp = ui.interact(up, ui.make_persistent_id((id_salt, "arrow_up")), Sense::click());
    let down_resp = ui.interact(
        down,
        ui.make_persistent_id((id_salt, "arrow_down")),
        Sense::click(),
    );

    let pal = crate::theme::palette_of(ui);
    let painter = ui.painter_at(ui.clip_rect().intersect(strip));
    // 两侧 3px 与上下 15px 补成槽色（egui 只画中间 9px，且槽是 4px 圆角；这里都抹平）。
    for r in [up, down, left, right] {
        painter.rect_filled(r, CornerRadius::ZERO, pal.scrollbar_track);
    }

    let mut delta = 0.0;
    for (label, rect, resp, up_dir) in [
        ("up", up, &up_resp, true),
        ("down", down, &down_resp, false),
    ] {
        let hold_key = ui.make_persistent_id((id_salt, label, "hold"));
        let step = hold_units(ui, resp, hold_key);
        if step > 0.0 {
            delta += if up_dir { -STEP } else { STEP } * step;
        }
        let color = if resp.hovered() || resp.is_pointer_button_down_on() {
            pal.scrollbar_hover
        } else {
            pal.scrollbar
        };
        let c = rect.center();
        let tri = if up_dir {
            vec![
                pos2(c.x, c.y - TRI_H * 0.5),
                pos2(c.x - TRI_W * 0.5, c.y + TRI_H * 0.5),
                pos2(c.x + TRI_W * 0.5, c.y + TRI_H * 0.5),
            ]
        } else {
            vec![
                pos2(c.x, c.y + TRI_H * 0.5),
                pos2(c.x - TRI_W * 0.5, c.y - TRI_H * 0.5),
                pos2(c.x + TRI_W * 0.5, c.y - TRI_H * 0.5),
            ]
        };
        painter.add(Shape::convex_polygon(tri, color, Stroke::NONE));
    }

    if delta != 0.0 {
        let target = clamp_offset(out.state.clamped_offset().y, delta, max);
        ui.ctx()
            .data_mut(|d| d.insert_temp(ui.make_persistent_id((id_salt, "pending_offset")), target));
        ui.ctx().request_repaint();
    }
}

/// 按住连发：按下的当帧返回 1，之后每 `HOLD_RATE` 秒返回 1；松手清状态。
fn hold_units(ui: &Ui, resp: &egui::Response, key: egui::Id) -> f32 {
    if !resp.is_pointer_button_down_on() {
        ui.ctx().data_mut(|d| d.remove_temp::<(f64, f64)>(key));
        return 0.0;
    }
    let now = ui.input(|i| i.time);
    match ui.ctx().data(|d| d.get_temp::<(f64, f64)>(key)) {
        None => {
            ui.ctx().data_mut(|d| d.insert_temp(key, (now, now)));
            1.0
        }
        Some((t0, last)) if now - t0 >= HOLD_DELAY && now - last >= HOLD_RATE => {
            ui.ctx().data_mut(|d| d.insert_temp(key, (t0, now)));
            1.0
        }
        Some(_) => {
            ui.ctx().request_repaint_after(Duration::from_millis(16));
            0.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(x0: f32, y0: f32, x1: f32, y1: f32) -> Rect {
        Rect::from_min_max(pos2(x0, y0), pos2(x1, y1))
    }

    /// 失败路径：内容不溢出时**不得**画条（否则会出现一条不可滚动的假条）。
    #[test]
    fn no_bar_when_content_fits() {
        assert!(!should_paint(500.0, 500.0));
        assert!(!should_paint(480.0, 500.0));
        assert!(!should_paint(500.4, 500.0));
        assert!(should_paint(501.0, 500.0));
    }

    /// 失败路径：箭头步进越过两端时夹回边界，不能出现负偏移或越界回弹。
    #[test]
    fn arrow_step_clamps_to_bounds() {
        assert_eq!(clamp_offset(0.0, -STEP, 100.0), 0.0);
        assert_eq!(clamp_offset(90.0, STEP, 100.0), 100.0);
        assert_eq!(clamp_offset(50.0, STEP, 100.0), 90.0);
        // 无滚动余量时任何步进都留在原地（max=0 的退化态）。
        assert_eq!(clamp_offset(0.0, STEP, 0.0), 0.0);
        assert_eq!(clamp_offset(0.0, -STEP, -5.0), 0.0);
    }

    /// 边界输入：高度为 0 / 小于两个箭头 / 恰好等于两个箭头的可用区，轨道高度不得为正。
    #[test]
    fn track_degenerates_on_tiny_area() {
        let empty = track_from_avail(r(0.0, 10.0, 400.0, 10.0), None);
        assert!(empty.height() <= 0.0, "零高度区仍算出轨道: {empty:?}");
        let tiny = track_from_avail(r(0.0, 10.0, 400.0, 20.0), None);
        assert!(tiny.height() <= 0.0, "10px 区仍算出轨道: {tiny:?}");
        let exact = track_from_avail(r(0.0, 10.0, 400.0, 40.0), None);
        assert!(exact.height() <= 0.0, "恰好 30px 区仍算出轨道: {exact:?}");
        // max_height 把轨道截到上限高度里（而不是按整个可用区算）。
        let capped = track_from_avail(r(0.0, 10.0, 400.0, 800.0), Some(200.0));
        assert_eq!(capped.height(), 200.0 - 2.0 * STRIP_W);
    }

    /// 几何：条带贴内容视图右缘、宽 15；两端箭头正方形 15×15，与实测图 427..441 口径一致。
    /// 注意坐标来源不同：`track_from_avail` 吃的是滚动区**外框**（右侧含 15px 预留），
    /// `strip_of` 吃的是内容视图 `inner_rect`（右缘就是条带左缘）。
    #[test]
    fn strip_is_fifteen_px_on_right_edge() {
        let inner = r(8.0, 110.0, 427.0, 620.0);
        let outer = r(8.0, 110.0, 442.0, 620.0);
        let strip = strip_of(inner);
        assert_eq!(strip.left(), 427.0);
        assert_eq!(strip.right(), 442.0);
        assert_eq!(strip.width(), STRIP_W);
        let up = Rect::from_min_size(strip.min, vec2(STRIP_W, STRIP_W));
        let down = Rect::from_min_size(pos2(strip.left(), strip.bottom() - STRIP_W), vec2(STRIP_W, STRIP_W));
        assert_eq!(up.height(), 15.0);
        assert_eq!(down.bottom(), inner.bottom());
        // 中间段轨道（show 之前交给 scroll_bar_rect 的那块）在两端箭头之间。
        let track = track_from_avail(outer, None);
        assert_eq!(track.top(), inner.top() + 15.0);
        assert_eq!(track.bottom(), inner.bottom() - 15.0);
        // egui 只消费 `scroll_bar_rect` 的**沿轴**范围，横轴由 inner_rect+边距决定，
        // 所以这里只钉纵向两端（横向右侧恒等于滚动区外框右缘）。
        assert_eq!(track.right(), outer.right());
    }
}
