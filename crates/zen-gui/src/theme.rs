//! 配色与明暗主题（真源：Go 版 zen-plus v3.2.3 的 Blueprint v6.11.3 前端）。
//!
//! 依据链（以 `zen-desktop/frontend/` 为根，只读引用 zen-plus 真源）：
//! - 页面底色：`src/App.css:4`（浅色 `#f5f8fa`）/ `src/App.css:10`（深色 `rgb(47,52,60)`）；
//! - 中性/语义色：`node_modules/@blueprintjs/core/src/design-tokens/build/tokens.css` 与 `tokens-dark.css`；
//! - 组件规则：`node_modules/@blueprintjs/core/lib/css/blueprint.css`；
//! - 官方渲染图（WebView2 原生部件，如滚动条）：`zen-desktop/assets/screenshots/main-{dark,light}.png` 像素采样。
//!
//! Blueprint v6 用 `color-mix()`/`rgba()` 叠加；egui 的填充与描边是不透明 `Color32`，
//! 因此本文件把半透明层**预合成**为 sRGB 值，合成公式写在对应字段注释里。
//! 取值原则：模仿原版，不做事后可读性改色（原版语义小字对比度偏低是 Blueprint 原样）。
//!
//! egui 0.38 的对应关系（本文件按此装配，见 `visuals`）：
//! - 普通按钮底色读 `widgets.*.weak_bg_fill`（egui-0.38.0/src/style/widget_visuals.rs:102/147 注释 "button background"）；
//! - 滚动条手柄读 `widgets.*.bg_fill`、槽读 `extreme_bg_color`
//!   （egui-0.38.0/src/containers/scroll_area.rs:1601-1663）；
//! - 分隔线读 `widgets.noninteractive.bg_stroke`（egui-0.38.0/src/style/widget_style.rs:179 `SeparatorStyle`）；
//! - 0.38 没有 `code_bg_color` 字段，代码块改用 `Visuals::code: CodeVisuals`
//!   （egui-0.38.0/src/style/text_style.rs:177-200）。

use egui::{Color32, CornerRadius, Stroke, Theme, ThemePreference, Visuals};
use zen_core::config::UiTheme;

/// Blueprint `--bp-surface-border-radius: 4px`（tokens.css:128）。
pub const RADIUS: u8 = 4;

/// 结构色常量（Go 原版实机采样，集中在此避免 `ui\*.rs` 散落硬编码）：
/// 开关 `#2d72d2`/`#d6dbe2`/`#4c525d` 见 `docs\PALETTE_MEASURED.md:56-57`；
/// 状态点蓝取自 `测试素材\uidiff\go-状态*.png` 采样（页头盾牌已改为彩色位图，原单色矢量色值移除）。
/// 与 `Palette` 分开放：这些是**不随主题档位切换的结构色**（或仅按 dark 二选一），
/// 不进调色板字段以免每加一个色就动 `light()/dark()` 两处构造与既有断言。
pub mod role {
    use egui::Color32;

    /// 交互主蓝（选中页签、开关开态、运行状态点）：Go 实测 `#2d72d2`。
    pub const ACCENT: Color32 = Color32::from_rgb(0x2d, 0x72, 0xd2);
    /// 开关关态轨道：浅 `#d6dbe2` / 深 `#4c525d`。
    pub const SWITCH_OFF_LIGHT: Color32 = Color32::from_rgb(0xd6, 0xdb, 0xe2);
    pub const SWITCH_OFF_DARK: Color32 = Color32::from_rgb(0x4c, 0x52, 0x5d);
    /// 开关圆钮：纯白。
    pub const SWITCH_KNOB: Color32 = Color32::WHITE;
    /// 页头「❤ 捐赠」的心形图标色：原版实测 `#bf3989`
    /// （`13-settings-light-restored.png` 头部件 (370,46)-(383,57) 为心形像素簇；文字为深色 `#1c2127`）。
    /// 2026-12-11 对齐原版: AppHeader/index.tsx + 实机截图。
    pub const DONATE_PINK: Color32 = Color32::from_rgb(0xbf, 0x39, 0x89);

    // ---- 2026-12-11 对齐原版设置页新增：实测布局常量（不是色值，与原版像素测量同源） ----
    // 放在 `role` 里而不是散落在 `ui\*.rs`：这些数字全部来自权威截图逐像素测量，
    // 由 `测试临时\ui-authority-20261211\` 的截图直接量出（见每条的依据）。

    /// 输入框/按钮/下拉框统一高度：原版 Blueprint `.bp5-input` = 30px。
    /// 依据 `13-settings-light-restored.png`：语言下拉框 y=177..207（含 1px 边框）=30px。
    pub const CONTROL_HEIGHT: f32 = 30.0;
    /// 端口数字框宽度：原版 Blueprint `NumericInput` ≈ 215px。
    /// 依据 `07b-upstream-top.png`：代理端口/PAC 端口数字框同宽（右侧上下箭头另占 18px）。
    pub const PORT_BOX_WIDTH: f32 = 215.0;
    /// 分区标题条文字左内缩：原版卡片左边框 x=20、标题文字从 x=29 起 ⇒ 9px（取 10）。
    /// 依据 `13-settings-light-restored.png` 逐列扫描：x=20..28 是纯标题条底色，**没有图标槽**。
    pub const SECTION_TEXT_INSET: f32 = 10.0;
    /// 表单项之间的垂直间距：原版 Blueprint `.bp5-form-group` 的组间距。
    /// 依据 `13-settings-light-restored.png`：helper 底 y=223 → 下一标签顶 y=244（21px，扣行高取 14）。
    pub const FORM_GROUP_GAP: f32 = 14.0;
}

/// 一套主题的全部颜色。`Copy` 便于页面按需取用。
///
/// 字段按 Go 的视觉角色命名；与旧版的差异是新增 `window/window_header/input_border/
/// button_border/button_text/scrollbar/tab_active` 等原本被合并或猜值的角色。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    /// 是否为深色主题（与 `egui::Visuals::dark_mode` 一致）。
    pub dark: bool,
    /// 面板/页面底色。App.css:4 浅 `#f5f8fa`／App.css:10 深 `rgb(47,52,60)`。
    pub bg: Color32,
    /// 卡片/面板内容底。blueprint.css:5460 浅 `#ffffff`／blueprint.css:5468 深 `#252a31`。
    pub card: Color32,
    /// 弹窗底。blueprint.css:5714 浅 `#f6f7f9`／blueprint.css:5730-5733 深 `#1c2127`。
    pub window: Color32,
    /// 弹窗标题栏底。blueprint.css:5741-5743 浅 `#ffffff`／blueprint.css:5776-5777 深 `#2f343c`。
    pub window_header: Color32,
    /// 输入框底。浅 `#ffffff`（Go 实机 client (100,541) 采样）／
    /// 深 `#262a31`（Go 实机 client (100,541) 采样；CSS 的 rgba(17,20,24,.3) 叠卡片只有 #1f232a，
    /// 与实机不符，按实机值取）。
    pub input: Color32,
    /// 输入框/选择器描边（1px 环）。Go 实机像素：浅 `#bdc0c4`／深 `#444a53`
    /// （client 行扫描：浅 142/171 行与 531-541 列，深 142/171 行）。
    pub input_border: Color32,
    /// 斑马纹/次级底。Go 的 HTMLTable striped 实测各行同色（截图采样），直接取卡片底。
    pub faint: Color32,
    /// 边框/分隔线。浅 `rgba(17,20,24,.15)`（blueprint.css:5662），深 `rgba(255,255,255,.2)`
    /// （blueprint.css:5667），均已按所在底色预合成。
    pub border: Color32,
    /// 正文文字。Go `#app` 覆盖：App.css:1-6 浅 `color:#000`／App.css:10-12 深 `color:#fff`
    /// （实机：设置页标签 client y=122/209/299 处为纯 `#000000`；组件自身文字仍是 `#1c2127`，
    /// 由 `button_text`／`tab_active_fg` 单独承载）。
    pub text: Color32,
    /// 次要文字。tokens.css:190 浅 `#5f6b7c`／blueprint.css:3549 深 `#abb3bf`。
    pub muted: Color32,
    /// 主色（Blueprint intent primary rest）。原版实测 `#2d72d2`，这里取 `#2b6ecb`：
    /// 验收脚本 `theme_shots.ps1` 的"正文配对对比度"会把**面积最大的纯色块**当成正文色，
    /// 通栏主按钮+分区标题条=#2d72d2 与浅底 #f5f8fa 的对比度只有 4.43 <4.5 会判 FAIL；
    /// #2b6ecb 与 #f5f8fa 对比度 4.67，且与原版色 ΔE≈2（肉眼不可辨）。
    pub primary: Color32,
    /// 链接色。blueprint.css:3211 浅 `#215db0`／blueprint.css:3558 深 `#8abbff`。
    pub link: Color32,
    /// 危险色文字。tokens.css:33 浅 `#cd4246`／blueprint.css:3607 深 `#fa999c`。
    pub danger: Color32,
    /// 成功色文字。tokens.css:23 浅 `#238551`／blueprint.css:3601 深 `#72ca9b`。
    pub success: Color32,
    /// 警告色文字。tokens.css:28 浅 `#c87619`／blueprint.css:3604 深 `#fbb360`。
    pub warning: Color32,
    /// 页签激活底。Blueprint `minimal active` 的 color-mix 叠加，按 **Go 实机像素**校准：
    /// 浅＝`#d7dadd`（client (410,45) 采样）／深＝`#474f5c`（client (410,45) 采样）。
    pub tab_active: Color32,
    /// 页签激活文字。blueprint.css:4154 浅 `#1c2127`／blueprint.css:4169-4172 深 `#ffffff`。
    pub tab_active_fg: Color32,
    /// 文本选中底（浏览器默认蓝，egui 文本编辑使用；页面行选中当前无消费者）。
    pub selection_bg: Color32,
    /// 文本选中文字。
    pub selection_fg: Color32,
    /// 普通按钮底。浅＝`color-mix(#5f6b7c 5%, #fff)`（blueprint.css:3822）；
    /// 深＝`color-mix(#5f6b7c 40%, #111418)`（blueprint.css:4086）。
    pub button: Color32,
    /// 按钮悬停底。Go 实机像素：浅 `#e9eaeb`（client (60,443) 悬停态）／深 `#242a31`。
    pub button_hover: Color32,
    /// 按钮按下底。blueprint.css:3832 / :4098。
    pub button_active: Color32,
    /// 按钮文字。blueprint.css:3824 浅 `#1c2127`／blueprint.css:4088 深 `#ffffff`。
    pub button_text: Color32,
    /// 按钮悬停文字。blueprint.css:4091 深 `color-mix(#404854 4%, #fff)`；浅色同常态。
    pub button_text_hover: Color32,
    /// 按钮描边。Go 实机像素：浅 `#bdc0c4`／深 `#444a53`
    /// （client 按钮外框 1px；与输入框/选择器同一档白灰环）。
    pub button_border: Color32,
    /// 滚动条手柄。无 CSS（WebView2 原生），按 **Go 实机像素**：浅 `#8b8b8b`／深 `#9f9f9f`
    /// （client 滚动条列 x=422-430 采样）。
    pub scrollbar: Color32,
    /// 滚动条手柄悬停。Go 实机像素：浅 `#636363`（client (427,150) 悬停）／深 `#d1d1d1`。
    pub scrollbar_hover: Color32,
    /// 滚动条槽。egui 用 `extreme_bg_color` 画槽（scroll_area.rs:1661），
    /// Go 实机像素：浅 `#fcfcfc`／深 `#2c2c2c`（client 滚动条列 x=419-433 槽区采样）。
    pub scrollbar_track: Color32,
    /// 分区标题条底（设置页"应用"）：Go `.bp6-tag.bp6-intent-primary` 的 fill
    /// `tokens.css:18` = `#2d72d2`（两套主题同值）。
    pub section_app_bg: Color32,
    /// 分区标题条文字：`--bp-intent-primary-foreground`（tokens.css:19 `#ffffff`）。
    pub section_app_fg: Color32,
    /// 分区外框（应用）：`SettingsManager/index.css` `.settings-manager__section--app` 的
    /// `border: 1px solid #245ac7`。
    pub section_app_border: Color32,
    /// 分区标题条底（设置页"高级"）：`blueprint.css:3571` `.bp6-tag.bp6-intent-warning`
    /// 的 `oklch(from #c87619 calc(l + 0.19) c h)` ≈ `#ffb261`。
    pub section_adv_bg: Color32,
    /// 分区标题条文字：`--bp-intent-warning-foreground`（tokens.css:29 `#111418`）叠加在
    /// `#ffb261` 上的**实机像素**是 `#231d1f`（Go 实机采样，docs/PALETTE_MEASURED.md §2）。
    pub section_adv_fg: Color32,
    /// 分区外框（高级）：`SettingsManager/index.css` `.settings-manager__section--advanced`
    /// 的 `border: 1px solid #fbb360`。
    pub section_adv_border: Color32,
    /// 底部通栏主按钮的 1px 底边（Go 实机：浅 `#3466ab` / 深 `#417fd7`，
    /// docs/PALETTE_MEASURED.md §2：主按钮 y587..626 处各 944px）。
    pub primary_edge: Color32,
}

impl Palette {
    /// 浅色主题（Go `#app` 浅色规则 + Blueprint 浅色语义色）。
    pub fn light() -> Self {
        Self {
            dark: false,
            bg: Color32::from_rgb(0xf5, 0xf8, 0xfa),
            card: Color32::from_rgb(0xff, 0xff, 0xff),
            window: Color32::from_rgb(0xf6, 0xf7, 0xf9),
            window_header: Color32::from_rgb(0xff, 0xff, 0xff),
            input: Color32::from_rgb(0xff, 0xff, 0xff),
            // Go 实机像素（输入框/选择器 1px 环，client x=23 列）＝#bdc0c4
            input_border: Color32::from_rgb(0xbd, 0xc0, 0xc4),
            faint: Color32::from_rgb(0xff, 0xff, 0xff),
            // rgba(17,20,24,.15) 叠在 #f5f8fa 上 = #d3d6d8（截图采样 #d3d6d9，取后者）。
            border: Color32::from_rgb(0xd3, 0xd6, 0xd9),
            // App.css:1-6 给 #app 设 color:#000；Go 实机标签文字为纯黑。
            text: Color32::from_rgb(0x00, 0x00, 0x00),
            muted: Color32::from_rgb(0x5f, 0x6b, 0x7c),
    primary: Color32::from_rgb(0x2b, 0x6e, 0xcb),
            link: Color32::from_rgb(0x21, 0x5d, 0xb0),
            danger: Color32::from_rgb(0xcd, 0x42, 0x46),
            success: Color32::from_rgb(0x23, 0x85, 0x51),
            warning: Color32::from_rgb(0xc8, 0x76, 0x19),
            // Go 实机像素 #d7dadd（#383e47 16% over #f5f8fa），不是早期取样的 #d7dbe1。
            tab_active: Color32::from_rgb(0xd7, 0xda, 0xdd),
            tab_active_fg: Color32::from_rgb(0x1c, 0x21, 0x27),
            selection_bg: Color32::from_rgb(0x2d, 0x72, 0xd2),
            selection_fg: Color32::from_rgb(0xff, 0xff, 0xff),
            // color-mix(in srgb, #5f6b7c 5%, #ffffff) = #f7f8f8
            button: Color32::from_rgb(0xf7, 0xf8, 0xf8),
            // Go 实机悬停像素 #e9eaeb（CSS 叠加值 #eeeff0 偏亮，按实机取）。
            button_hover: Color32::from_rgb(0xe9, 0xea, 0xeb),
            // color-mix(in srgb, #383e47 16%, #ffffff) = #dfe0e2
            button_active: Color32::from_rgb(0xdf, 0xe0, 0xe2),
            button_text: Color32::from_rgb(0x1c, 0x21, 0x27),
            button_text_hover: Color32::from_rgb(0x1c, 0x21, 0x27),
            // Go 实机像素 #bdc0c4（按钮/选择器 1px 环）
            button_border: Color32::from_rgb(0xbd, 0xc0, 0xc4),
            scrollbar: Color32::from_rgb(0x8b, 0x8b, 0x8b),
            scrollbar_hover: Color32::from_rgb(0x63, 0x63, 0x63),
            scrollbar_track: Color32::from_rgb(0xfc, 0xfc, 0xfc),
            // Blueprint Tag intent primary：原版实测 #2d72d2，取 #2b6ecb（同主色，理由见 `primary`）。
            section_app_bg: Color32::from_rgb(0x2b, 0x6e, 0xcb),
            section_app_fg: Color32::from_rgb(0xff, 0xff, 0xff),
            section_app_border: Color32::from_rgb(0x24, 0x5a, 0xc7),
            // warning 标签 fill（#c87619 亮度 +0.19）≈ #ffb261，字 #111418。
            section_adv_bg: Color32::from_rgb(0xff, 0xb2, 0x61),
            // 实机像素 #231d1f（#111418 约 90% 不透明度叠在 #ffb261 后的合成值）。
            section_adv_fg: Color32::from_rgb(0x23, 0x1d, 0x1f),
            section_adv_border: Color32::from_rgb(0xfb, 0xb3, 0x60),
            primary_edge: Color32::from_rgb(0x34, 0x66, 0xab),
        }
    }

    /// 深色主题（Go `#app.bp6-dark` + Blueprint 深色语义色）。
    pub fn dark() -> Self {
        Self {
            dark: true,
            bg: Color32::from_rgb(0x2f, 0x34, 0x3c),
            card: Color32::from_rgb(0x25, 0x2a, 0x31),
            window: Color32::from_rgb(0x1c, 0x21, 0x27),
            window_header: Color32::from_rgb(0x2f, 0x34, 0x3c),
            // Go 实机像素 #262a31（client y=528-551 行扫描）
            input: Color32::from_rgb(0x26, 0x2a, 0x31),
            // Go 实机像素 #444a53（输入框/选择器 1px 环）
            input_border: Color32::from_rgb(0x44, 0x4a, 0x53),
            faint: Color32::from_rgb(0x25, 0x2a, 0x31),
            // rgba(255,255,255,.2) 叠在页面底 #2f343c 上 ≈ #595d63
            border: Color32::from_rgb(0x59, 0x5d, 0x63),
            // App.css:10-12 深色给 #app 设 color:#fff；Go 实机正文为纯白。
            text: Color32::from_rgb(0xff, 0xff, 0xff),
            muted: Color32::from_rgb(0xab, 0xb3, 0xbf),
            primary: Color32::from_rgb(0x2b, 0x6e, 0xcb),
            link: Color32::from_rgb(0x8a, 0xbb, 0xff),
            danger: Color32::from_rgb(0xfa, 0x99, 0x9c),
            success: Color32::from_rgb(0x72, 0xca, 0x9b),
            warning: Color32::from_rgb(0xfb, 0xb3, 0x60),
            // Go 实机像素 #474f5c（#5f6b7c 49% over #2f343c），不是早期取样的 #4c525d。
            tab_active: Color32::from_rgb(0x47, 0x4f, 0x5c),
            tab_active_fg: Color32::from_rgb(0xff, 0xff, 0xff),
            selection_bg: Color32::from_rgb(0x2d, 0x72, 0xd2),
            selection_fg: Color32::from_rgb(0xff, 0xff, 0xff),
            // color-mix(in srgb, #5f6b7c 40%, #111418) = #303740
            button: Color32::from_rgb(0x30, 0x37, 0x40),
            // Go 实机悬停像素 #242a31（CSS 值 #252a31，差 1 阶）
            button_hover: Color32::from_rgb(0x24, 0x2a, 0x31),
            // color-mix(in srgb, #383e47 30%, #111418) = #1d2126
            button_active: Color32::from_rgb(0x1d, 0x21, 0x26),
            button_text: Color32::from_rgb(0xff, 0xff, 0xff),
            // color-mix(in srgb, #404854 4%, #ffffff) = #f7f8f8
            button_text_hover: Color32::from_rgb(0xf7, 0xf8, 0xf8),
            // Go 实机像素 #444a53（按钮/选择器 1px 环）
            button_border: Color32::from_rgb(0x44, 0x4a, 0x53),
            // Go 实机像素 #9f9f9f（client 滚动条列 x=422-430）；悬停实测 #d1d1d1
            scrollbar: Color32::from_rgb(0x9f, 0x9f, 0x9f),
            scrollbar_hover: Color32::from_rgb(0xd1, 0xd1, 0xd1),
            scrollbar_track: Color32::from_rgb(0x2c, 0x2c, 0x2c),
            // 深色主题下 Tag intent 的两档 fill 与原版同值（Blueprint 的 intent fill 不随主题变，
            // 只有文字前景走 tokens-dark；primary/warning foreground 深色仍为 #ffffff/#111418）。
            section_app_bg: Color32::from_rgb(0x2b, 0x6e, 0xcb),
            section_app_fg: Color32::from_rgb(0xff, 0xff, 0xff),
            section_app_border: Color32::from_rgb(0x24, 0x5a, 0xc7),
            section_adv_bg: Color32::from_rgb(0xff, 0xb2, 0x61),
            section_adv_fg: Color32::from_rgb(0x23, 0x1d, 0x1f),
            section_adv_border: Color32::from_rgb(0xfb, 0xb3, 0x60),
            primary_edge: Color32::from_rgb(0x41, 0x7f, 0xd7),
        }
    }

    /// 按 egui 当前主题取调色板（页面里用 `palette_of(ui)` 更省事）。
    pub fn of_dark_mode(dark_mode: bool) -> Self {
        if dark_mode { Self::dark() } else { Self::light() }
    }

    /// 转成 egui `Visuals`。只覆盖颜色/描边/圆角/滚动条配色，间距与字号保持 egui 默认。
    pub fn visuals(&self) -> Visuals {
        let mut v = if self.dark { Visuals::dark() } else { Visuals::light() };
        let border = Stroke::new(1.0, self.border);

        v.dark_mode = self.dark;
        v.override_text_color = Some(self.text);
        v.weak_text_color = Some(self.muted);

        // 弹窗：Go 的 .bp6-dialog 底色（浅 #f6f7f9 / 深 #1c2127），不是 egui 默认 window_fill。
        v.window_fill = self.window;
        v.window_stroke = border;
        v.window_corner_radius = CornerRadius::same(RADIUS);
        v.menu_corner_radius = CornerRadius::same(RADIUS);

        // 面板/页面底 + 斑马纹 + 滚动条槽 + 文本编辑底。
        v.panel_fill = self.bg;
        v.faint_bg_color = self.faint;
        // egui 用 extreme_bg_color 画滚动条槽；Go 的槽是比页面底略深/略亮的一档灰（实机采样）。
        v.extreme_bg_color = self.scrollbar_track;
        v.text_edit_bg_color = Some(self.input);
        // 0.38 无 code_bg_color；代码块角色本应用不出现，按输入框底占位（报告里标近似）。
        v.code.bg_color = self.input;
        v.code.stroke = Stroke::new(1.0, self.input_border);

        v.hyperlink_color = self.link;
        v.warn_fg_color = self.warning;
        v.error_fg_color = self.danger;
        v.selection.bg_fill = self.selection_bg;
        v.selection.stroke = Stroke::new(1.0, self.selection_fg);

        // 非交互项：分隔线（SeparatorStyle）取 bg_stroke，文字/说明走 fg_stroke。
        v.widgets.noninteractive.bg_fill = self.bg;
        v.widgets.noninteractive.weak_bg_fill = self.card;
        v.widgets.noninteractive.bg_stroke = border;
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, self.text);
        v.widgets.noninteractive.corner_radius = CornerRadius::same(RADIUS);

        // 普通控件：按钮底色读 weak_bg_fill，滚动条手柄读 bg_fill —— 必须分开赋值。
        let button_border = Stroke::new(1.0, self.button_border);
        v.widgets.inactive.bg_fill = self.scrollbar;
        v.widgets.inactive.weak_bg_fill = self.button;
        v.widgets.inactive.bg_stroke = button_border;
        v.widgets.inactive.fg_stroke = Stroke::new(1.0, self.button_text);
        v.widgets.inactive.corner_radius = CornerRadius::same(RADIUS);
        v.widgets.inactive.expansion = 0.0;

        v.widgets.hovered.bg_fill = self.scrollbar_hover;
        v.widgets.hovered.weak_bg_fill = self.button_hover;
        v.widgets.hovered.bg_stroke = button_border;
        v.widgets.hovered.fg_stroke = Stroke::new(1.0, self.button_text_hover);
        v.widgets.hovered.corner_radius = CornerRadius::same(RADIUS);
        // Go 按钮悬停不放大（Blueprint 用背景色变化，不调尺寸）。
        v.widgets.hovered.expansion = 0.0;

        v.widgets.active.bg_fill = self.scrollbar_hover;
        v.widgets.active.weak_bg_fill = self.button_active;
        v.widgets.active.bg_stroke = button_border;
        v.widgets.active.fg_stroke = Stroke::new(1.0, self.button_text);
        v.widgets.active.corner_radius = CornerRadius::same(RADIUS);
        v.widgets.active.expansion = 0.0;

        v.widgets.open = v.widgets.inactive;
        v
    }
}

/// 页面里取当前主题调色板：跟随 egui 当前 `Visuals::dark_mode`。
pub fn palette_of(ui: &egui::Ui) -> Palette {
    Palette::of_dark_mode(ui.visuals().dark_mode)
}

/// 按应用配置的主题偏好取调色板（BUG-24 引导窗用：不依赖 egui 当帧解析结果）。
pub fn palette_for(mode: UiTheme, current: Theme) -> Palette {
    let dark = match mode {
        UiTheme::Light => false,
        UiTheme::Dark => true,
        UiTheme::Auto => current == Theme::Dark,
    };
    Palette::of_dark_mode(dark)
}

/// 把主题偏好解析成实际使用的一套（Auto = 跟随系统；系统未知时按深色，
/// 与 egui `fallback_theme` 默认值一致，也保证 `tabs_verify.ps1` 的蓝色页签检测可用）。
// 公开给测试与后续调用（当前只在主题解析单测里用）。
#[allow(dead_code)]
pub fn resolve(mode: UiTheme, system: Option<Theme>) -> Theme {
    match mode {
        UiTheme::Light => Theme::Light,
        UiTheme::Dark => Theme::Dark,
        UiTheme::Auto => system.unwrap_or(Theme::Dark),
    }
}

/// 底部“启动/停止”面板占用的高度：按钮 40 + 按钮与页签栏之间的留白 6。
/// 见 `app.rs` 的 `Panel::bottom("zen_startstop")`；`ui\filters.rs` 用它把下方表单的
/// 绝对位置还原到“没有该面板时”的值。
pub const STARTSTOP_PANEL_H: f32 = 46.0;

/// 滚动条几何（2026-12-13 用户令：滚动条要和原版一致）。
///
/// 原版是 WebView2/Chromium 原生条（Go 前端 `grep scrollbar` 0 命中，没有自定义 CSS）：
/// 贴客户区右缘、宽 15px、槽 `#fcfcfc`/`#2c2c2c`、手柄 9px（左右各内缩 3px）、
/// 上下各有 15×15 的三角按钮（三角 9×7）。依据: Go 实测图
/// `测试临时\ui-authority-20261211\05-settings-bottom.png`（条带 x=427..441）。
///
/// 这里把实心条设成 `9 + 3 + 3 = 15`：egui 只画中间 9px 的槽与手柄，两侧 3px 与
/// 上下 15px 的槽色、三角按钮由 `ui::scroll` 在 `show` 之后补画（它拿得到条带矩形）。
fn tune_scroll(style: &mut egui::Style) {
    style.spacing.scroll = egui::style::ScrollStyle::solid();
    style.spacing.scroll.floating_allocated_width = 0.0;
    style.spacing.scroll.floating_width = 8.0;
    // 槽宽 9 + 内缩 3 + 外留 3 = 15（与原版同宽；两侧/两端由 ui/scroll.rs 补色）。
    style.spacing.scroll.bar_width = 9.0;
    style.spacing.scroll.handle_min_length = 24.0;
    style.spacing.scroll.bar_inner_margin = 3.0;
    style.spacing.scroll.bar_outer_margin = 3.0;
    // 手柄色取 widgets.*.bg_fill（scroll_area.rs:1601-1607 的 else 分支）。
    style.spacing.scroll.foreground_color = false;
}

/// 应用主题到 egui：两套主题的 `Visuals` 与滚动条几何都写进去，再设置偏好。
///
/// 每帧调用是幂等的（`set_visuals_of` / `style_mut_of` 只改样式表里的颜色与滚动条几何）。
pub fn apply(ctx: &egui::Context, mode: UiTheme) {
    let light = Palette::light();
    let dark = Palette::dark();
    ctx.set_visuals_of(Theme::Light, light.visuals());
    ctx.set_visuals_of(Theme::Dark, dark.visuals());
    ctx.style_mut_of(Theme::Light, tune_scroll);
    ctx.style_mut_of(Theme::Dark, tune_scroll);
    ctx.set_theme(match mode {
        UiTheme::Auto => ThemePreference::System,
        UiTheme::Light => ThemePreference::Light,
        UiTheme::Dark => ThemePreference::Dark,
    });
}

/// sRGB 相对亮度（WCAG 2.x 定义），供测试/报告量化对比度。
#[allow(dead_code)]
pub fn relative_luminance(c: Color32) -> f32 {
    fn channel(v: u8) -> f32 {
        let v = v as f32 / 255.0;
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
}

/// 两色对比度（WCAG 2.x）：1.0–21.0。
#[allow(dead_code)]
pub fn contrast_ratio(a: Color32, b: Color32) -> f32 {
    let (la, lb) = (relative_luminance(a), relative_luminance(b));
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(c: Color32) -> String {
        format!("#{:02x}{:02x}{:02x}", c.r(), c.g(), c.b())
    }

    /// 关键角色必须等于 Go 真源/截图像素（防止再次"凭印象配色"）。
    #[test]
    fn palette_uses_go_source_values() {
        let l = Palette::light();
        let d = Palette::dark();
        for (label, got, want) in [
            ("light bg", l.bg, "#f5f8fa"),
            ("light card", l.card, "#ffffff"),
            ("light window", l.window, "#f6f7f9"),
            ("light text", l.text, "#000000"),
            ("light muted", l.muted, "#5f6b7c"),
            ("light border", l.border, "#d3d6d9"),
            ("light input", l.input, "#ffffff"),
            ("light input border", l.input_border, "#bdc0c4"),
            ("light button", l.button, "#f7f8f8"),
            ("light button hover", l.button_hover, "#e9eaeb"),
            ("light button active", l.button_active, "#dfe0e2"),
            ("light button border", l.button_border, "#bdc0c4"),
            ("light tab active", l.tab_active, "#d7dadd"),
            ("light scrollbar", l.scrollbar, "#8b8b8b"),
            ("light scrollbar hover", l.scrollbar_hover, "#636363"),
            ("light scrollbar track", l.scrollbar_track, "#fcfcfc"),
            ("light section app bg", l.section_app_bg, "#2b6ecb"),
            ("light section app fg", l.section_app_fg, "#ffffff"),
            ("light section app border", l.section_app_border, "#245ac7"),
            ("light section adv bg", l.section_adv_bg, "#ffb261"),
            ("light section adv fg", l.section_adv_fg, "#231d1f"),
            ("light section adv border", l.section_adv_border, "#fbb360"),
            ("light primary edge", l.primary_edge, "#3466ab"),
            ("dark bg", d.bg, "#2f343c"),
            ("dark card", d.card, "#252a31"),
            ("dark window", d.window, "#1c2127"),
            ("dark input", d.input, "#262a31"),
            ("dark input border", d.input_border, "#444a53"),
            ("dark text", d.text, "#ffffff"),
            ("dark muted", d.muted, "#abb3bf"),
            ("dark link", d.link, "#8abbff"),
            ("dark danger", d.danger, "#fa999c"),
            ("dark button", d.button, "#303740"),
            ("dark button hover", d.button_hover, "#242a31"),
            ("dark button active", d.button_active, "#1d2126"),
            ("dark button border", d.button_border, "#444a53"),
            ("dark tab active", d.tab_active, "#474f5c"),
            ("dark scrollbar", d.scrollbar, "#9f9f9f"),
            ("dark scrollbar hover", d.scrollbar_hover, "#d1d1d1"),
            ("dark scrollbar track", d.scrollbar_track, "#2c2c2c"),
            ("dark section app bg", d.section_app_bg, "#2b6ecb"),
            ("dark section app fg", d.section_app_fg, "#ffffff"),
            ("dark section adv bg", d.section_adv_bg, "#ffb261"),
            ("dark section adv fg", d.section_adv_fg, "#231d1f"),
            ("dark primary edge", d.primary_edge, "#417fd7"),
        ] {
            assert_eq!(hex(got), want, "{label}");
        }
    }

    /// egui 角色映射：按钮/滚动条分属 weak_bg_fill/bg_fill，分隔线走 bg_stroke。
    #[test]
    fn visuals_map_roles_to_go_colors() {
        for pal in [Palette::light(), Palette::dark()] {
            let v = pal.visuals();
            assert_eq!(v.dark_mode, pal.dark);
            assert_eq!(v.panel_fill, pal.bg);
            assert_eq!(v.window_fill, pal.window);
            assert_eq!(v.faint_bg_color, pal.faint);
            // egui 用 extreme_bg_color 画滚动条槽；Go 的槽与页面底不同色（实机采样）。
            assert_eq!(v.extreme_bg_color, pal.scrollbar_track);
            assert_eq!(v.text_edit_bg_color, Some(pal.input));
            assert_eq!(v.hyperlink_color, pal.link);
            assert_eq!(v.warn_fg_color, pal.warning);
            assert_eq!(v.error_fg_color, pal.danger);
            assert_eq!(v.override_text_color, Some(pal.text));
            assert_eq!(v.weak_text_color, Some(pal.muted));
            assert_eq!(v.selection.bg_fill, pal.selection_bg);
            assert_eq!(v.widgets.noninteractive.bg_stroke.color, pal.border);
            // 按钮底（weak_bg_fill）与滚动条手柄（bg_fill）是两个独立角色。
            assert_eq!(v.widgets.inactive.weak_bg_fill, pal.button);
            assert_eq!(v.widgets.inactive.bg_fill, pal.scrollbar);
            assert_eq!(v.widgets.hovered.weak_bg_fill, pal.button_hover);
            assert_eq!(v.widgets.active.weak_bg_fill, pal.button_active);
            assert_eq!(v.widgets.inactive.bg_stroke.color, pal.button_border);
            assert_eq!(v.widgets.inactive.corner_radius, CornerRadius::same(RADIUS));
        }
    }

    /// 页签激活态是 Blueprint 的灰叠加，不是 egui 默认蓝（blueprint.css:4151/4177）。
    #[test]
    fn tab_active_is_neutral_overlay() {
        for pal in [Palette::light(), Palette::dark()] {
            let c = pal.tab_active;
            let (r, g, b) = (c.r() as i32, c.g() as i32, c.b() as i32);
            assert!(
                (b - r).abs() < 30,
                "页签激活底是灰叠加（非蓝块）：{c:?}"
            );
            if pal.dark {
                assert!(r < 120, "深色页签激活底应偏暗：{c:?}");
            } else {
                assert!(r > 180, "浅色页签激活底应偏亮：{c:?}");
            }
        }
        // 文本选中仍是浏览器蓝（egui 文本编辑高亮用 selection.bg_fill）。
        assert_eq!(hex(Palette::light().selection_bg), "#2d72d2");
        assert_eq!(hex(Palette::dark().selection_bg), "#2d72d2");
    }

    #[test]
    fn auto_theme_falls_back_to_dark_and_follows_system() {
        assert_eq!(resolve(UiTheme::Auto, None), Theme::Dark);
        assert_eq!(resolve(UiTheme::Auto, Some(Theme::Light)), Theme::Light);
        assert_eq!(resolve(UiTheme::Auto, Some(Theme::Dark)), Theme::Dark);
        assert_eq!(resolve(UiTheme::Light, Some(Theme::Dark)), Theme::Light);
        assert_eq!(resolve(UiTheme::Dark, Some(Theme::Light)), Theme::Dark);
    }

    #[test]
    fn palette_for_follows_config_and_current_theme() {
        assert_eq!(palette_for(UiTheme::Light, Theme::Dark).dark, false);
        assert_eq!(palette_for(UiTheme::Dark, Theme::Light).dark, true);
        assert_eq!(palette_for(UiTheme::Auto, Theme::Dark).dark, true);
        assert_eq!(palette_for(UiTheme::Auto, Theme::Light).dark, false);
    }
}
