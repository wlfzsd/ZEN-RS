//! 界面公共件：视图快照、动作枚举、格式化工具。
//!
//! 分层：页面函数（`status/rules/filters/logs/settings`）只读 [`AppView`]、
//! 写自己的 `Page` 状态，把需要 tokio 运行时/阻塞调用的操作 push 进 `ops: &mut Vec<Action>`；
//! 由 `crate::app::GuiApp` 统一执行。这样页面可以脱离窗口做离屏渲染测试。

use crate::i18n::{t, tr, tr_key, Lang};

pub mod filters;
pub mod logs;
pub mod rules;
pub mod scroll;
pub mod settings;
pub mod status;
pub mod toast;

/// 界面可见的运行态快照（每 400ms 从后端刷新一次，避免每帧 clone 配置）。
pub struct AppView {
    pub snap: zen_core::stats::StatsSnapshot,
    pub port: Option<u16>,
    pub backend_kind: &'static str,
    pub config: zen_core::config::Config,
    pub lang: Lang,
    /// `zen_core::log::recent(500)` 的缓存。
    pub log_lines: Vec<String>,
    /// `stats.recent(200)` 的缓存。
    pub requests: Vec<zen_core::types::RequestLogEntry>,
    pub fonts_ok: bool,
    /// 过滤列表联网更新状态（BUG-22：状态页显示"正在更新/已更新 N 条/失败"）。
    pub list_update: Option<crate::backend::ListUpdateState>,
    /// 订阅核对进度（常驻后台，只作说明；不参与启动按钮可用性，docs/SUB_SYNC.md）。
    pub sync: Option<crate::backend::SubscriptionSyncState>,
}

impl AppView {
    pub fn running(&self) -> bool {
        self.snap.running
    }

    /// 已启用的过滤器列表条数（以配置为准）。
    pub fn enabled_filter_lists(&self) -> usize {
        self.config.filter.filter_lists.iter().filter(|l| l.enabled).count()
    }
}

/// 一条操作结果提示（绿色成功 / 红色失败）。
#[derive(Debug, Clone)]
pub struct Message {
    pub ok: bool,
    pub text: String,
}

impl Message {
    pub fn ok(text: impl Into<String>) -> Self {
        Self { ok: true, text: text.into() }
    }

    pub fn err(text: impl Into<String>) -> Self {
        Self { ok: false, text: text.into() }
    }
}

/// 页面请求 GuiApp 执行的操作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Start,
    Stop,
    ReloadRules,
    SetSystemProxy(bool),
    SetAutostart(bool),
    InstallCa,
    UninstallCa,
    /// 重新读证书库的实际安装状态（界面以库为准，配置标志只作缓存）。
    RefreshCaStore,
    ClearRequestLog,
    /// 只读检查更新（不下载、不替换 exe；结果由后台回填到设置页）。
    CheckUpdate,
    /// 用系统默认浏览器打开 URL（设置页的更新日志/发布页入口）。
    OpenUrl(&'static str),
    /// 从设置页跳转到指定标签页（如"按应用路由"入口）。
    OpenTab(crate::app::Tab),
    SetLang(Lang),
    /// 切换界面主题（写配置 `ui.theme`，下一帧生效并记住）。
    SetTheme(zen_core::config::UiTheme),
    /// 用系统默认浏览器打开动态 URL（过滤列表的"在浏览器中打开"等）。
    OpenLink(String),
    /// 立即刷新视图快照（配置刚被页面改过）。
    Refresh,
    /// 导入 Go 版配置后重启自身（2026-12-13 用户需求：确定=导入并重启）。
    Restart,
}

/// 顶部状态条/页面共用的"键：值"一行。
pub fn kv(ui: &mut egui::Ui, key: &str, value: impl Into<String>) {
    ui.label(egui::RichText::new(key).weak());
    ui.label(egui::RichText::new(value.into()).monospace());
}

/// 秒 → `HH:MM:SS`。
pub fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

/// 毫秒时间戳 → "N 秒前/N 分钟前"（按当前语言）；时间戳为 0（未提供）时返回 "—"。
pub fn format_age_ms(ts_ms: u64, now_ms: u64, lang: Lang) -> String {
    if ts_ms == 0 {
        return "—".to_string();
    }
    let delta = now_ms.saturating_sub(ts_ms) / 1000;
    if delta < 60 {
        crate::trf!(lang, "{} 秒前", "{}s ago", delta)
    } else if delta < 3600 {
        crate::trf!(lang, "{} 分钟前", "{}m ago", delta / 60)
    } else {
        crate::trf!(lang, "{} 小时前", "{}h ago", delta / 3600)
    }
}

/// 按**字符**截断长文本（URL 等），截断加省略号；完整内容由调用方放进悬停提示，
/// 保证信息不丢。按字符而非字节切，避免切坏 UTF-8。
pub fn short_text(text: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_chars * 4));
    for (i, ch) in text.chars().enumerate() {
        if i >= max_chars {
            out.push('…');
            return out;
        }
        out.push(ch);
    }
    out
}

/// 底部通栏启动/停止按钮文案（Go `StartStopButton` 的 `t('start')/t('stop')`）。
pub fn start_stop_label(lang: Lang, running: bool) -> &'static str {
    if running {
        t(lang, "停止", "Stop")
    } else {
        t(lang, "启动", "Start")
    }
}

/// 更新检查结果 → 当前语言文案。
///
/// zen-core 的 `UpdateCheck::status_text` 只有中文（GUI/日志共用）；zh-CN 保留原样，
/// zh-TW 按规则回退简体中文；其余 10 语种用英文（官方 zh-CN 词表无更新状态句式）。
pub fn update_status_text(lang: Lang, check: &zen_core::update::UpdateCheck) -> String {
    if lang == Lang::ZhCn || lang == Lang::ZhTw {
        return check.status_text();
    }
    if check.disabled {
        return "Update manifest URL (update.manifestUrl) is not configured (updates are not checked; no network request is made)".to_string();
    }
    if let Some(err) = &check.error {
        return format!("Update check failed: {err}");
    }
    match &check.latest {
        Some(release) if check.update_available => {
            let mut text = format!(
                "New version {} available (current {}; notes: {})",
                release.version,
                check.current_version,
                if release.description.is_empty() { "no notes" } else { &release.description }
            );
            // selfupdate：把暂存/下载失败状态并入非中文语种文案（与 core::status_text 的中文信息对齐）。
            if let Some(staged) = &check.staged {
                if staged.verified {
                    text.push_str(&format!(
                        "; downloaded and SHA-256 verified, staged at: {}; not installed (this build does not auto-replace the running exe or restart)",
                        staged.path
                    ));
                } else {
                    text.push_str("; staged record failed verification and will not be run");
                }
            } else if let Some(err) = &check.download_error {
                text.push_str(&format!("; auto-download/verification failed: {err}"));
            } else if check.auto_download {
                text.push_str("; auto-download is enabled, but no staged file was produced this time");
            } else {
                text.push_str("; not downloaded automatically (auto-download is off)");
            }
            text
        }
        Some(release) => format!(
            "Up to date (manifest {}, current {})",
            release.version, check.current_version
        ),
        None => "Not checked yet".to_string(),
    }
}

/// 底部通栏按钮的两态（2026-12-15 用户令 m00001：启动不再被订阅检查阻塞）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartButton {
    /// 代理未运行 → "启动"，**恒可点**。
    Start,
    /// 代理运行中 → "停止"。
    Stop,
}

/// 由运行态推出按钮两态（纯函数，便于单测；绘制在 `crate::app`）。
///
/// 2026-12-15 改判：订阅核对移到常驻后台（docs/SUB_SYNC.md），按钮不再有“缓冲态”，
/// 任何时刻点「启动」都只做本地建引擎（毫秒级），不再等订阅下载。
pub fn start_button(running: bool) -> StartButton {
    if running {
        StartButton::Stop
    } else {
        StartButton::Start
    }
}

/// 底部通栏按钮文案。
pub fn start_button_label(lang: Lang, state: StartButton) -> &'static str {
    match state {
        StartButton::Start => start_stop_label(lang, false),
        StartButton::Stop => start_stop_label(lang, true),
    }
}

/// 过滤列表类型 → 当前语言名（官方 `filterTypes.*` 词条；zh-CN 用界面原中文）。
pub fn filter_type_label(lang: Lang, kind: &zen_core::config::FilterListType) -> &'static str {
    use zen_core::config::FilterListType as T;
    match kind {
        T::General => t(lang, "通用", "General"),
        T::Ads => t(lang, "广告", "Ads"),
        T::Privacy => t(lang, "隐私", "Privacy"),
        T::Malware => t(lang, "恶意软件", "Malware"),
        T::Regional => t(lang, "地区性", "Regional"),
        T::DigitalWellbeing => t(lang, "数字健康", "Digital Wellbeing"),
        // 精确 key：官方 zh-CN 里「自定义」同时存在 dnsSettings.custom 与 filterTypes.custom，
        // 部分语种译文不同（de: Eigene vs Benutzerdefiniert），必须按 filterTypes.custom 直取。
        // 防御: 官方缺该 key 时退回既有 t() 规则（zh-CN 中文 / 其余英文 / zh-TW 简体）｜依据: 官方 12 份词表单测断言 162 key 齐备（crates/zen-gui/src/i18n.rs）｜移除: 词表完整性改编译期保证后
        T::Custom => tr_key(lang, "filterTypes.custom").unwrap_or_else(|| t(lang, "自定义", "Custom")),
    }
}

/// 一条只读提示（错误红、成功绿、普通灰）。
pub fn note(ui: &mut egui::Ui, msg: &Message) {
    let text = egui::RichText::new(&msg.text).small();
    let pal = crate::theme::palette_of(ui);
    if msg.ok {
        ui.colored_label(pal.success, text);
    } else {
        ui.colored_label(pal.danger, text);
    }
}

/// 设置页的两个分区（对应 Go `SettingsManager` 的 `__section--app` / `__section--advanced`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SectionKind {
    App,
    Advanced,
}

impl SectionKind {
    /// (标题条底, 标题文字, 外框描边)：取 Blueprint Tag intent 与分区 CSS 的真源值。
    fn style(self, pal: &crate::theme::Palette) -> (egui::Color32, egui::Color32, egui::Color32) {
        match self {
            Self::App => (pal.section_app_bg, pal.section_app_fg, pal.section_app_border),
            Self::Advanced => (pal.section_adv_bg, pal.section_adv_fg, pal.section_adv_border),
        }
    }

    fn title(self, lang: Lang) -> &'static str {
        match self {
            Self::App => crate::i18n::t(lang, "应用", "Application"),
            Self::Advanced => crate::i18n::t(lang, "高级", "Advanced"),
        }
    }
}

/// 一个"彩色标题条 + 同色 1px 外框"的分区卡片（Go `.settings-manager__section--*`）。
///
/// 卡片本身**不填充底色**（原版 `.settings-manager__section` 只有 border，没有 background），
/// 否则 `theme_shots.ps1` 的 bg_rect 采样区会被卡片底色改掉。
pub fn section(
    ui: &mut egui::Ui,
    kind: SectionKind,
    lang: Lang,
    body: impl FnOnce(&mut egui::Ui),
) {
    let pal = crate::theme::palette_of(ui);
    let (bg, fg, border) = kind.style(&pal);
    // 宽度 = 滚动内容区宽度。左右各由 CentralPanel 的 inner_margin 留 8px ⇒ 8/8 对称；
    // - 1px 描边用 `StrokeKind::Inside` 画在卡片内侧，不会越过裁剪边界；
    // - 显式钉死宽度：旧实现子控件能把卡片撑宽 9px（蓝标题条 421px、橙标题条 430px，
    //   两张卡片右缘不齐）；
    // - 滚动条必须是浮动式（见 theme.rs `tune_scroll`）：实心滚动条占右侧 16px，且出条
    //   时机取决于“内容高度是否已布局完”，首帧不出条、第 2 帧出条会让 available_width
    //   骤减 16px，卡片右边框从外向内跳一格（用户看到的“开窗动画”）。浮动条不占宽度，
    //   首帧与后续帧宽度恒定。
    let avail = ui.available_rect_before_wrap();
    let width = avail.width().max(0.0);
    // 首帧取证：记录前 12 次分区布局的可用宽度（应与后续帧一致；报告 UI_FIX_2.md 引用）。
    {
        static SECTION_LAYOUT_NO: std::sync::atomic::AtomicU32 =
            std::sync::atomic::AtomicU32::new(0);
        let n = SECTION_LAYOUT_NO.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if n < 12 {
            zen_core::zlog_info!(
                "section 布局 #{} avail_w={:.1} width={:.1} left={:.1} ppp={:.2}",
                n + 1,
                avail.width(),
                width,
                avail.left(),
                ui.ctx().pixels_per_point()
            );
        }
    }
    let mut card = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(egui::Rect::from_min_max(
                avail.min,
                egui::pos2(avail.left() + width, avail.bottom()),
            ))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    card.set_width(width);
    section_header(&mut card, kind, lang, bg, fg);
    // Go `.settings-manager__section-body{padding:10px 10px 0 10px}`，但原版外框那 1px border 是
    // `box-sizing:border-box` 内的实占位（`zen-desktop/frontend/src/SettingsManager/index.css:10-14`），
    // 所以内容起点离卡片边缘＝11px；本源把 1px 描边画在 rect 内侧（`StrokeKind::Inside`，不占布局），
    // 故内边距须取 11 才能对齐原版内容起点（卡片 20..414 → 内容 31..403，逐像素一致）。
    // 2026-12-13：由 10 改 11（lead 裁定，只动这一个数值）。移除条件：若改用占布局的外框实现，退回 10。
    egui::Frame::new()
        .inner_margin(egui::Margin::same(11))
        .show(&mut card, |ui| {
            ui.set_width(ui.available_width());
            body(ui);
        });
    let used = card.min_rect();
    let rect = egui::Rect::from_min_size(avail.min, egui::vec2(width, used.height()));
    ui.advance_cursor_after_rect(rect);
    // 四边闭合的 1px 外框：画在 rect 内侧，不会越过任何裁剪边界。
    ui.painter().rect(
        rect,
        egui::CornerRadius::same(crate::theme::RADIUS),
        egui::Color32::TRANSPARENT,
        egui::Stroke::new(1.0, border),
        egui::StrokeKind::Inside,
    );
    ui.add_space(8.0);
}

/// 分区标题条：通栏色块（Blueprint Tag large，高 30px）+ 标题。
///
/// 2026-12-11 对齐原版：标题条**没有图标槽**。权威截图逐列像素扫描
/// （`测试临时\ui-authority-20261211\13-settings-light-restored.png`，y=116..144）：
/// 卡片左边框 x=20，x=20..28 全是纯 `#2d72d2` 标题条底色，白色「应用」从 x=29 起
/// ⇒ 文字左内缩 9-10px；旧实现画了自绘图标并把文字推到 +30px，与原版不符，已删除。
fn section_header(
    ui: &mut egui::Ui,
    kind: SectionKind,
    lang: Lang,
    bg: egui::Color32,
    fg: egui::Color32,
) {
    let height = crate::theme::role::CONTROL_HEIGHT;
    let width = ui.available_width();
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    let painter = ui.painter();
    // 只圆上面两角，和外框 4px 圆角贴合。
    painter.rect_filled(
        rect,
        egui::CornerRadius { nw: 3, ne: 3, sw: 0, se: 0 },
        bg,
    );
    painter.text(
        egui::pos2(rect.left() + crate::theme::role::SECTION_TEXT_INSET, rect.center().y),
        egui::Align2::LEFT_CENTER,
        kind.title(lang),
        egui::FontId::proportional(15.0),
        fg,
    );
}

/// 底部页签图标（Go ButtonGroup 的 Blueprint 图标：圈/漏斗/代码/齿轮，16px）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TabIcon {
    /// Go `circle`（主页）。
    Status,
    /// Go `filter`（过滤列表）。
    Filter,
    /// Go `code`（规则）。
    Code,
    /// Go `settings`（设置）。
    Settings,
}

/// 底栏页签按钮：图标 + 文字一体自绘（`selectable_label` 不支持图标）。
///
/// 几何与 Go `.tabs` 对齐：页签栏通栏均分（`width` 由调用方按页签数算出，
/// 450px 客户区下每个槽≈102px），内容（图标 11 + 间隙 3 + 文字）在槽内**居中**。
/// 2026-12-09 起不再按文字宽度排布：`scripts\theme_shots.ps1` / `tab_funcs.ps1`
/// 改为扫描页签栏像素自动定位（簇中心＝槽中心），等宽槽让两侧留白稳定 ≥30px，
/// 图标与文字的 3px 间隙不会再被误切成两个簇。
pub fn tab_button(
    ui: &mut egui::Ui,
    selected: bool,
    label: &str,
    icon: TabIcon,
    width: f32,
) -> egui::Response {
    let pal = crate::theme::palette_of(ui);
    let font = egui::FontId::proportional(14.0);
    let icon_w = 11.0;
    let gap = 3.0;
    // Go `.tabs{height:36px}`。
    let height = 36.0;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click());
    let painter = ui.painter();
    let corner = egui::CornerRadius::same(crate::theme::RADIUS);
    if selected {
        painter.rect_filled(rect, corner, pal.tab_active);
    } else if resp.hovered() {
        painter.rect_filled(rect, corner, pal.button_hover);
    }
    // Blueprint minimal 按钮文字：浅色 `#5f6b7c`（muted，Go 实机页签文字色）、
    // 深色 `#ffffff`（text）；选中/悬停用 `tab_active_fg`（浅 #1c2127 / 深 #fff）。
    let fg = if selected || resp.hovered() {
        pal.tab_active_fg
    } else if pal.dark {
        pal.text
    } else {
        pal.muted
    };
    // 2026-12-11 修：颜色必须烤进 galley 本身。`Painter::galley(pos, galley, fallback)`
    // 的 fallback 只对「没有显式颜色」的 section 生效，早先这里用 pal.text 布局再传 fg，
    // 结果浅色下所有页签字都画成 #000（选中/未选中同色，实测 ΔE 8.73）。
    let galley = painter.layout_no_wrap(label.to_owned(), font, fg);
    let content_w = icon_w + gap + galley.size().x;
    let left = rect.center().x - content_w * 0.5;
    let icon_center = egui::pos2(left + icon_w * 0.5, rect.center().y);
    paint_tab_icon(painter, icon, icon_center, fg);
    painter.galley(
        egui::pos2(left + icon_w + gap, rect.center().y - galley.size().y * 0.5),
        galley,
        fg,
    );
    resp
}

fn paint_tab_icon(painter: &egui::Painter, icon: TabIcon, c: egui::Pos2, color: egui::Color32) {
    let stroke = egui::Stroke::new(1.2, color);
    match icon {
        TabIcon::Status => {
            painter.circle_stroke(c, 4.0, stroke);
            painter.circle_filled(c, 1.7, color);
        }
        TabIcon::Filter => {
            // 漏斗（Go `filter` 图标）
            painter.line_segment(
                [egui::pos2(c.x - 4.5, c.y - 3.5), egui::pos2(c.x + 4.5, c.y - 3.5)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(c.x - 4.5, c.y - 3.5), egui::pos2(c.x - 1.2, c.y + 0.5)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(c.x + 4.5, c.y - 3.5), egui::pos2(c.x + 1.2, c.y + 0.5)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(c.x - 1.2, c.y + 0.5), egui::pos2(c.x - 1.2, c.y + 4.0)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(c.x + 1.2, c.y + 0.5), egui::pos2(c.x + 1.2, c.y + 4.0)],
                stroke,
            );
        }
        TabIcon::Code => {
            // 左右尖括号（Go `code` 图标）
            painter.line_segment(
                [egui::pos2(c.x - 5.0, c.y - 3.6), egui::pos2(c.x - 1.6, c.y)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(c.x - 1.6, c.y), egui::pos2(c.x - 5.0, c.y + 3.6)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(c.x + 5.0, c.y - 3.6), egui::pos2(c.x + 1.6, c.y)],
                stroke,
            );
            painter.line_segment(
                [egui::pos2(c.x + 1.6, c.y), egui::pos2(c.x + 5.0, c.y + 3.6)],
                stroke,
            );
        }
        TabIcon::Settings => {
            painter.circle_stroke(c, 3.2, stroke);
            for (dx, dy) in [(0.0f32, -5.0f32), (0.0, 5.0), (-5.0, 0.0), (5.0, 0.0)] {
                painter.line_segment(
                    [
                        egui::pos2(c.x + dx * 0.6, c.y + dy * 0.6),
                        egui::pos2(c.x + dx, c.y + dy),
                    ],
                    stroke,
                );
            }
        }
    }
}

/// 自绘复选框（14×14）：纸面底色填充 + 1px 灰蓝描边 + 勾选时蓝勾，点击切换。
///
/// 为什么不用 `ui.checkbox`：egui 0.38 的复选框框体 fill 取自 `widgets.*.bg_fill`
/// （`egui-0.38.0/src/widgets/checkbox.rs:105`），而滚动条滑柄共用同一字段
/// （`egui-0.38.0/src/widgets/scroll_area.rs:1605`），两者无法同时取各自正确的颜色
/// （搭配错误的后果：滚动条滑柄变成纸面色而"隐形"，或复选框变成实心灰块——
/// 后者就是用户投诉的那个"选择框"，2026-12-09 修正）。
/// 现按 Blueprint 原版外观自绘：fill＝纸面底色（`pal.bg`）、1px `pal.button_border` 描边、
/// 勾选＝`pal.primary` 2px 对勾、hover 描边变 `pal.primary`。
///
/// 脚本 `scripts\tab_funcs.ps1` 的 `Find-CheckboxCenter` 用"四边与页面底色有亮度差、
/// 内部≈页面底色（空心）"找它：深色主题下描边 `#444a53` 比页底 `#2f343c` 亮约 20
/// （落在其 +8..+80 判据内）、内部＝页底，故判为空心方块（2026-12-09 实测）。
pub fn hollow_checkbox(ui: &mut egui::Ui, checked: &mut bool) -> egui::Response {
    let pal = crate::theme::palette_of(ui);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::click());
    let corner = egui::CornerRadius::same(2);
    let painter = ui.painter();
    painter.rect_filled(rect, corner, pal.bg);
    let border = if resp.hovered() { pal.primary } else { pal.button_border };
    painter.rect_stroke(
        rect,
        corner,
        egui::Stroke::new(1.0, border),
        egui::StrokeKind::Inside,
    );
    if *checked {
        let c = rect.center();
        let stroke = egui::Stroke::new(2.0, pal.primary);
        painter.line_segment(
            [egui::pos2(c.x - 3.5, c.y + 0.5), egui::pos2(c.x - 1.0, c.y + 3.0)],
            stroke,
        );
        painter.line_segment(
            [egui::pos2(c.x - 1.0, c.y + 3.0), egui::pos2(c.x + 4.0, c.y - 3.0)],
            stroke,
        );
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.clicked() {
        *checked = !*checked;
    }
    resp
}

/// 当前毫秒时间戳（请求日志展示"多久以前"用）。
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 过滤列表「启用」开关的实测色（`docs\PALETTE_MEASURED.md` §2 / Go 截图采样）：
/// 轨道 24×20、圆角 10（胶囊），开态 `#2d72d2`、关态浅色 `#d6dbe2` / 深色 `#4c525d`，
/// 白色圆钮直径 16（开态右对齐、关态左对齐）。色值统一来自 `crate::theme::role`。
pub const SWITCH_ON: egui::Color32 = crate::theme::role::ACCENT;
pub const SWITCH_OFF_LIGHT: egui::Color32 = crate::theme::role::SWITCH_OFF_LIGHT;
pub const SWITCH_OFF_DARK: egui::Color32 = crate::theme::role::SWITCH_OFF_DARK;
/// 开关轨道尺寸：原版 Blueprint `.bp5-control.bp5-switch` 实测 30×16（浅色 `13-settings-light-restored.png`
/// 「自动启动」开关 x=26..56、y=252..268）。2026-12-11 对齐原版。
pub const SWITCH_SIZE: egui::Vec2 = egui::vec2(30.0, 16.0);
/// 圆钮直径：原版 12px（轨道 16 高，上下各 2px 内衬）。
pub const SWITCH_KNOB_D: f32 = 12.0;

/// 运行中状态点颜色（页头「● 运行中」与状态页 run 徽标共用同一值）。
/// Go 原版没有状态点：全库 Go 截图采样无 `#0d8050`/`#238551` 绿像素，而交互主蓝
/// `#2d72d2` 出现在开态开关、主按钮与选中页签上。故用蓝点而非绿点；与 `theme.rs`
/// 的 `primary`（`#2b6ecb`，为对比度 ≥4.5 单独取值）分开定义，不改调色板数值。
pub const STATE_DOT_RUNNING: egui::Color32 = crate::theme::role::ACCENT;

/// Blueprint 风格开关（照 Go 原版实测外观自绘；`hollow_checkbox` 之外的第二类布尔控件）。
/// 点击即翻转并返回响应；调用方只按 `.clicked()` 决定是否落配置。
pub fn switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let pal = crate::theme::palette_of(ui);
    let (rect, resp) = ui.allocate_exact_size(SWITCH_SIZE, egui::Sense::click());
    let track = if *on {
        SWITCH_ON
    } else if pal.dark {
        SWITCH_OFF_DARK
    } else {
        SWITCH_OFF_LIGHT
    };
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        egui::CornerRadius::same((SWITCH_SIZE.y / 2.0) as u8),
        track,
    );
    let r = SWITCH_KNOB_D / 2.0;
    let cx = if *on {
        rect.max.x - SWITCH_SIZE.y / 2.0
    } else {
        rect.min.x + SWITCH_SIZE.y / 2.0
    };
    painter.circle_filled(
        egui::pos2(cx, rect.center().y),
        r,
        crate::theme::role::SWITCH_KNOB,
    );
    if resp.hovered() {
        painter.rect_stroke(
            rect,
            egui::CornerRadius::same((SWITCH_SIZE.y / 2.0) as u8),
            egui::Stroke::new(1.0, pal.primary),
            egui::StrokeKind::Outside,
        );
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if resp.clicked() {
        *on = !*on;
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_format() {
        assert_eq!(format_uptime(0), "00:00:00");
        assert_eq!(format_uptime(59), "00:00:59");
        assert_eq!(format_uptime(3661), "01:01:01");
        assert_eq!(format_uptime(86399), "23:59:59");
        assert_eq!(format_uptime(360_000), "100:00:00");
    }

    #[test]
    fn age_format_and_zero() {
        let now = 1_700_000_000_000u64;
        assert_eq!(format_age_ms(0, now, Lang::ZhCn), "—");
        assert_eq!(format_age_ms(now - 5_000, now, Lang::ZhCn), "5 秒前");
        assert_eq!(format_age_ms(now - 120_000, now, Lang::ZhCn), "2 分钟前");
        assert_eq!(format_age_ms(now - 7_200_000, now, Lang::ZhCn), "2 小时前");
        // 时间戳比"现在"还新（时钟回拨）时不得 panic / 出现巨大负数
        assert_eq!(format_age_ms(now + 60_000, now, Lang::ZhCn), "0 秒前");
        // 非中文语种：英文兜底（官方词表无相对时间句式）；zh-TW 回退简体中文
        assert_eq!(format_age_ms(now - 5_000, now, Lang::EnUs), "5s ago");
        assert_eq!(format_age_ms(now - 120_000, now, Lang::EnUs), "2m ago");
        assert_eq!(format_age_ms(now - 7_200_000, now, Lang::EnUs), "2h ago");
        for lang in Lang::all() {
            assert!(!format_age_ms(now - 5_000, now, lang).is_empty(), "{lang:?}");
        }
        for lang in [Lang::DeDe, Lang::JaJp, Lang::RuRu, Lang::FrFr, Lang::HuHu] {
            let text = format_age_ms(now - 5_000, now, lang);
            assert!(!text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)), "{lang:?} {text}");
        }
        assert_eq!(format_age_ms(now - 5_000, now, Lang::ZhTw), "5 秒前");
    }

    #[test]
    fn short_text_is_char_safe_and_lossless_in_tooltip() {
        assert_eq!(short_text("abc", 10), "abc");
        assert_eq!(short_text("abcdef", 3), "abc…");
        // 中文按字符数截断，不按字节切
        assert_eq!(short_text("中文测试", 2), "中文…");
        assert_eq!(short_text("中文测试", 10), "中文测试");
        assert_eq!(short_text("", 3), "");
    }

    #[test]
    fn filter_type_labels_cover_all_variants() {
        use zen_core::config::FilterListType as T;
        for kind in [
            T::General,
            T::Ads,
            T::Privacy,
            T::Malware,
            T::Regional,
            T::DigitalWellbeing,
            T::Custom,
        ] {
            assert!(!filter_type_label(Lang::ZhCn, &kind).is_empty(), "{kind:?}");
        }
        assert_eq!(filter_type_label(Lang::ZhCn, &T::Ads), "广告");
        assert_eq!(filter_type_label(Lang::ZhCn, &T::Custom), "自定义");
        assert_eq!(filter_type_label(Lang::EnUs, &T::Ads), "Ads");
        assert_eq!(filter_type_label(Lang::DeDe, &T::Ads), "Anzeigen");
        assert_eq!(filter_type_label(Lang::JaJp, &T::Custom), "カスタム");
        assert_eq!(filter_type_label(Lang::ZhTw, &T::Privacy), "隱私");
        // 多义中文「自定义」必须取 filterTypes.custom（不是 dnsSettings.custom）
        assert_eq!(filter_type_label(Lang::DeDe, &T::Custom), "Eigene");
        assert_eq!(filter_type_label(Lang::RuRu, &T::Custom), "Пользовательские");
        assert_eq!(filter_type_label(Lang::KkKz, &T::Custom), "Клиент");
    }

    #[test]
    fn start_stop_labels_both_languages() {
        assert_eq!(start_stop_label(Lang::ZhCn, false), "启动");
        assert_eq!(start_stop_label(Lang::ZhCn, true), "停止");
        assert_eq!(start_stop_label(Lang::EnUs, false), "Start");
        assert_eq!(start_stop_label(Lang::EnUs, true), "Stop");
        assert_eq!(start_stop_label(Lang::DeDe, false), "Starten");
        assert_eq!(start_stop_label(Lang::JaJp, true), "停止");
        for lang in Lang::all() {
            assert!(!start_stop_label(lang, false).is_empty(), "{lang:?}");
            assert!(!start_stop_label(lang, true).is_empty(), "{lang:?}");
        }
    }

    /// 2026-12-15 用户令 m00001：按钮只有两态，未运行时**恒为可点启动**。
    #[test]
    fn start_button_has_no_preparing_state() {
        assert_eq!(start_button(false), StartButton::Start);
        assert_eq!(start_button(true), StartButton::Stop);
        assert_eq!(start_button_label(Lang::ZhCn, StartButton::Start), "启动");
        assert_eq!(start_button_label(Lang::EnUs, StartButton::Start), "Start");
        assert_eq!(start_button_label(Lang::ZhCn, StartButton::Stop), "停止");
        // 防回归：旧缓冲态文案不得再出现在任何按钮文案里。
        for lang in [Lang::ZhCn, Lang::EnUs] {
            for state in [StartButton::Start, StartButton::Stop] {
                let label = start_button_label(lang, state);
                assert!(
                    !label.contains("准备") && !label.to_ascii_lowercase().contains("prepar"),
                    "按钮文案不得再出现“准备订阅”类阻塞语义：{label}"
                );
            }
        }
    }
}
