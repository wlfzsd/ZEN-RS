//! 非阻塞 toast 队列：右下角堆叠、自动淡出、最多 3 条、可点击关闭。
//!
//! 2026-12-09 起：只依赖 egui 自带绘制 + `std::time::Instant`（不引入新 crate）。
//! 页面/后台任务的"关键事件"由 `GuiApp::drain` 转入这里，顶部单行提示仍保留给
//! 非关键消息（托盘动作、语言切换、开机自启失败等）。

use eframe::egui::{self, Align2, Color32, Context, Id, Rect, RichText, Vec2};
use crate::i18n::{t, Lang};
use crate::theme::Palette;
use std::time::{Duration, Instant};

/// 屏幕上同时最多显示 3 条（超出丢弃最旧那条）。
pub const MAX_TOASTS: usize = 3;
/// 单条寿命：4 秒后从队列移除（同时停止绘制）。
pub const TOAST_TTL: Duration = Duration::from_secs(4);
/// 寿命最后 1 秒线性淡出。
pub const TOAST_FADE: Duration = Duration::from_secs(1);

/// 单条最大宽度（px）；超长文案换行而不是横向撑爆窗口。
const MAX_WIDTH: f32 = 300.0;
/// 距屏幕右下角的边距（px）。
const EDGE_MARGIN: f32 = 12.0;
/// 底部页签栏+通栏启动按钮占位（px）：toast 贴底会盖住页签文字，实测会让
/// `scripts\tabs_verify.ps1` 的 TABBAR 判定识别出 6 个文字段（把 toast 当成第 6 个页签）
/// 而 FAIL；2026-12-09 页签栏改 36px 高并新增 40px 通栏启动按钮 ⇒ 预留 96px。
const BOTTOM_BAR_CLEARANCE: f32 = 96.0;
/// `theme_shots.ps1` 的底色采样带＝client 宽右侧 20%（x 80%..95.5%）。toast 必须避开它：
/// 实测 2026-12-09 把 toast 抬到页签栏上方后正好落进采样带，bg_rect 被拉偏 → T8 判 FAIL。
const BG_BAND_FRACTION: f32 = 0.2;
/// 采样带外侧再留 6px，防止抗锯齿/圆角像素渗进采样带。
const BG_BAND_MARGIN: f32 = 6.0;
/// 相邻两条 toast 的垂直间距（px）。
const GAP: f32 = 8.0;

/// toast 语义类型（只影响配色，不影响行为）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Success,
    Error,
    Info,
}

impl ToastKind {
    /// (底色, 描边色, 文字色)：全部取自主题调色板，禁止硬编码色值。
    /// 语义配对：Success→success 描边、Error→danger 描边、Info→link 描边；
    /// 底色/文字用卡片面与正文色，深色主题即 #72ca9b 系、浅色主题即 #238551 系
    /// （映射依据见 docs/PALETTE_MAP.md 的「toast 语义三元组」节）。
    fn palette(self, pal: &Palette) -> (Color32, Color32, Color32) {
        match self {
            Self::Success => (pal.card, pal.success, pal.text),
            Self::Error => (pal.card, pal.danger, pal.text),
            Self::Info => (pal.card, pal.link, pal.text),
        }
    }
}

/// 给颜色叠透明度（淡出用；不依赖 Ui::set_opacity，颜色自身带 alpha 最直观）。
fn with_alpha(color: Color32, alpha: f32) -> Color32 {
    let a = (alpha.clamp(0.0, 1.0) * color.a() as f32) as u8;
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a)
}

/// 一条待显示/正在显示的提示。
#[derive(Debug, Clone)]
pub struct Toast {
    pub kind: ToastKind,
    pub text: String,
    pub born: Instant,
    /// 稳定的 egui Area id 来源（删除其它条目后本条的 id 不变，避免状态错位）。
    seq: u64,
}

impl Toast {
    /// 相对出生时刻的不透明度：前 3 秒 1.0，最后 1 秒线性降到 0。
    fn alpha_at(&self, now: Instant) -> f32 {
        // 防御: 墙钟回拨（年龄算不出来）时按"刚出现"处理，不能 panic 也不能整条消失
        // | 依据: std::time::Instant 文档（checked_duration_since 回拨返回 None）
        // | 移除: 不再用墙钟计时（改单调计数）时
        let Some(age) = now.checked_duration_since(self.born) else {
            return 1.0;
        };
        if age >= TOAST_TTL {
            return 0.0;
        }
        let remain = TOAST_TTL.saturating_sub(age);
        if remain < TOAST_FADE {
            remain.as_secs_f32() / TOAST_FADE.as_secs_f32()
        } else {
            1.0
        }
    }
}

/// toast 队列（GuiApp 持有；页面不直接操作）。
#[derive(Debug, Default)]
pub struct ToastQueue {
    items: Vec<Toast>,
    next_seq: u64,
    /// 最近一帧每条 toast 的屏幕矩形（离屏渲染测试用它断言位置/堆叠，不参与逻辑）。
    last_rects: Vec<Rect>,
}

impl ToastQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// 入队一条提示；同文案已在队列里时只刷新计时/类型，不重复堆叠。
    pub fn push(&mut self, kind: ToastKind, text: impl Into<String>) {
        let text = text.into();
        // 防御: 空文案看不见却占一个名额，等于把真提示挤掉
        // | 依据: 本模块调用方均为格式化非空串（app.rs 的 drain/run_ops）
        // | 移除: 出现需要空白占位的场景
        if text.trim().is_empty() {
            return;
        }
        let now = Instant::now();
        if let Some(existing) = self.items.iter_mut().find(|t| t.text == text) {
            existing.kind = kind;
            existing.born = now;
            return;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.items.push(Toast { kind, text, born: now, seq });
        while self.items.len() > MAX_TOASTS {
            self.items.remove(0);
        }
    }

    /// 移除已过期的条目，返回移除条数（show 每帧调用，测试可直接注入 now）。
    pub fn prune(&mut self, now: Instant) -> usize {
        let before = self.items.len();
        self.items.retain(|t| t.alpha_at(now) > 0.0);
        before - self.items.len()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// 当前队列文案（测试/诊断用）。
    pub fn texts(&self) -> Vec<String> {
        self.items.iter().map(|t| t.text.clone()).collect()
    }

    /// 最近一帧每条 toast 的屏幕矩形（离屏渲染测试用）。
    pub fn last_rects(&self) -> &[Rect] {
        &self.last_rects
    }

    /// 渲染一帧：清理过期条 → 从右下角向上堆叠 → 处理关闭点击。
    /// 返回本帧移除的条数（过期 + 手动关闭）。
    pub fn show(&mut self, ctx: &Context, pal: &Palette, lang: Lang) -> usize {
        let now = Instant::now();
        let mut removed = self.prune(now);
        self.last_rects.clear();

        let mut bottom = 0.0f32;
        let mut close_index: Option<usize> = None;
        let count = self.items.len();
        for i in (0..count).rev() {
            let toast = &self.items[i];
            let alpha = toast.alpha_at(now);
            if alpha <= 0.0 {
                continue;
            }
            let (fill, stroke, text_color) = toast.kind.palette(pal);
            let id = Id::unique(("zen_toast", toast.seq));
            let text = toast.text.clone();
            // 横向：右沿停在 bg_rect 采样带左侧（宽 W 时右沿 = 0.8W − 6），纵向：抬到
            // 页签栏+通栏启动按钮之上。两者都是验收脚本（不可改）的硬约束。
            let band = ctx.input(|i| i.viewport_rect().width()) * BG_BAND_FRACTION + BG_BAND_MARGIN;
            let offset = Vec2::new(
                -band,
                -(EDGE_MARGIN + BOTTOM_BAR_CLEARANCE + bottom),
            );
            let area = egui::Area::new(id)
                .order(egui::Order::Foreground)
                .anchor(Align2::RIGHT_BOTTOM, offset)
                .show(ctx, |ui| {
                    ui.set_max_width(MAX_WIDTH);
                    egui::Frame::new()
                        .fill(with_alpha(fill, alpha))
                        .stroke(egui::Stroke::new(1.0, with_alpha(stroke, alpha)))
                        .corner_radius(6.0)
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(text.clone())
                                            .color(with_alpha(text_color, alpha))
                                            .small(),
                                    )
                                    .wrap(),
                                );
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("×")
                                                .color(with_alpha(text_color, alpha)),
                                        )
                                        .frame(false),
                                    )
                                    .on_hover_text(t(lang, "关闭提示", "Close notification"))
                                    .clicked()
                                {
                                    close_index = Some(i);
                                }
                            });
                        });
                });
            let rect = area.response.rect;
            self.last_rects.push(rect);
            // 防御: 首帧 Area 可能还没算出高度（rect 高度为 0），按最小行高兜底避免两条重叠
            // | 依据: egui Area 首帧 anchor 布局，尺寸在首帧后稳定
            // | 移除: 确认首帧 rect 恒有高度后
            bottom += rect.height().max(24.0) + GAP;
        }

        if let Some(i) = close_index {
            self.items.remove(i);
            removed += 1;
        }
        // 淡出期间按 100ms 刷新（无 toast 时不额外唤醒，随主界面 500ms 节奏）。
        if !self.items.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_caps_at_three_and_drops_oldest() {
        let mut q = ToastQueue::new();
        for n in 1..=5 {
            q.push(ToastKind::Info, format!("提示 {n}"));
        }
        assert_eq!(q.len(), MAX_TOASTS, "队列上限必须是 3 条");
        let texts = q.texts();
        assert_eq!(texts, vec!["提示 3", "提示 4", "提示 5"], "超限时丢最旧的");
    }

    #[test]
    fn expired_toasts_are_removed() {
        let now = Instant::now();
        let mut q = ToastQueue::new();
        q.push(ToastKind::Success, "已经过期的提示");
        // 把出生时刻回拨到刚好超过 TTL（模拟时间流逝，不 sleep）
        q.items[0].born = now - TOAST_TTL - Duration::from_millis(1);
        assert_eq!(q.prune(now), 1, "过期条目必须被移除");
        assert!(q.is_empty());

        // 未过期的必须保留；再入队一条新提示，只移除旧的那条。
        q.push(ToastKind::Info, "新提示");
        assert_eq!(q.prune(now), 0, "未过期的不能被移除");
        assert_eq!(q.len(), 1);
        assert_eq!(q.texts(), vec!["新提示"]);
    }

    #[test]
    fn same_text_is_deduped_instead_of_stacked() {
        let mut q = ToastQueue::new();
        q.push(ToastKind::Info, "规则已重新载入");
        q.push(ToastKind::Success, "规则已重新载入");
        assert_eq!(q.len(), 1, "同文案应刷新而不是重复堆叠");
        assert_eq!(q.texts()[0], "规则已重新载入");
        assert_eq!(q.items[0].kind, ToastKind::Success, "刷新时类型以最新为准");
    }

    #[test]
    fn headless_render_places_toasts_bottom_right_inside_screen() {
        // 模拟"真实界面每帧做的事"：给真实 egui Context 跑一帧，再用绘制矩形断言位置。
        let ctx = egui::Context::default();
        let mut q = ToastQueue::new();
        q.push(ToastKind::Info, "更新检查：已是最新版本");
        run_passes(&ctx, &mut q, 3);

        assert_eq!(q.len(), 1);
        let rect = *q.last_rects().first().expect("toast 必须产生绘制矩形");
        assert!(rect.min.x >= 0.0 && rect.max.x <= 800.0, "水平越界：{rect:?}");
        assert!(rect.min.y >= 0.0 && rect.max.y <= 600.0, "垂直越界：{rect:?}");
        // 右沿＝0.8W−6（避开 theme_shots 的 bg_rect 采样带），不是贴屏幕右边距。
        assert!(
            (800.0 - rect.max.x - (800.0 * BG_BAND_FRACTION + BG_BAND_MARGIN)).abs() <= 1.0,
            "toast 右沿必须停在 bg_rect 采样带之外：{rect:?}"
        );
        assert!(
            (600.0 - rect.max.y - EDGE_MARGIN - BOTTOM_BAR_CLEARANCE).abs() <= 1.0,
            "底边应抬到页签栏上方（边距 {}px）：{rect:?}",
            EDGE_MARGIN + BOTTOM_BAR_CLEARANCE
        );
    }

    #[test]
    fn stacked_toasts_do_not_overlap() {
        let ctx = egui::Context::default();
        let mut q = ToastQueue::new();
        for n in 1..=3 {
            q.push(ToastKind::Info, format!("提示 {n}"));
        }
        run_passes(&ctx, &mut q, 3);

        let rects = q.last_rects();
        assert_eq!(rects.len(), 3, "3 条都应绘制");
        // last_rects 顺序 = 由下往上（第一条在最底下）
        for pair in rects.windows(2) {
            assert!(
                pair[0].min.y >= pair[1].max.y,
                "两条 toast 矩形重叠：{:?} / {:?}",
                pair[0],
                pair[1]
            );
        }
        assert!(
            (600.0 - rects[0].max.y - EDGE_MARGIN - BOTTOM_BAR_CLEARANCE).abs() <= 1.0,
            "最底下一条贴底边：{:?}",
            rects[0]
        );
    }

    /// 离屏跑多帧：Area 的锚点位置要等内容尺寸测量后一帧才稳定（真实界面每帧都重绘）。
    fn run_passes(ctx: &Context, q: &mut ToastQueue, frames: usize) {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0))),
            ..Default::default()
        };
        for _ in 0..frames {
            // 防御: 离屏测试没有渲染器消费纹理，epaint 的 Drop 会 debug_assert 纹理增量必须为空
            // | 依据: epaint-0.38.0/src/textures.rs 的 TexturesDelta Drop 校验
            // | 移除: 测试改为接真实 glow 渲染器时
            let mut out = ctx.run_pass(input.clone(), |ctx| {
                q.show(ctx, &Palette::dark(), Lang::ZhCn);
            });
            out.textures_delta.clear();
        }
    }
}
