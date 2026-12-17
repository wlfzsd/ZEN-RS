//! GUI 应用主体：eframe `App` 实现 + 页面调度 + 异步桥。
//!
//! 单进程结构：
//! - eframe/winit 在自己的事件循环里跑 `GuiApp` 的 `logic`/`ui`（主线程）；
//! - 代理跑在同一个进程的 tokio 多线程运行时里（`main.rs` 创建，`Handle` 传进来）；
//! - 两边只通过 `Backend`（共享配置/统计）+ 一个 `UiMsg` 队列通信，
//!   后台任务完成后 `request_repaint()`，界面下一帧消费消息。

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::backend::Backend;
use crate::i18n::{t, tr, Lang};
use crate::instance::WakeWatch;
use crate::quit::QuitWatch;
use crate::tray::{Tray, TrayAction};
use crate::tray_show;
use crate::ui::toast::{self, ToastKind};
use crate::ui::{self, Action, AppView, Message};
use crate::ui::settings::CaStoreState;
use zen_core::config::UiTheme;

/// 后台任务回传给界面的消息。
pub enum UiMsg {
    Started(u16),
    Stopped,
    Reloaded,
    SystemProxy(bool),
    Autostart(bool),
    CaInstalled,
    CaUninstalled,
    /// 证书库实际状态查询结果（`Ok(true)`=已安装；`Err`=查询失败原文）。
    CaStore(Result<bool, String>),
    /// 只读更新检查完成（成功或带失败文案）。
    UpdateChecked(zen_core::update::UpdateCheck),
    Error { op: &'static str, msg: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// 主页＝运行态（原版 `App.tsx:97-101`：停止＝NonIdealState，运行＝请求日志卡片流）。
    Home,
    /// 过滤列表（原版页签 `过滤列表`）。
    Filters,
    /// 规则（原版页签 `规则`）。
    Rules,
    /// 设置（原版页签 `设置`）。
    Settings,
}

impl Tab {
    /// 原版 IA 只有 4 个页签（`zen-desktop/frontend/src/App.tsx:97-101`：主页/过滤列表/规则/设置）。
    /// 原版没有独立「日志」页：运行日志与请求日志全部并入主页（见 `ui\status.rs` 的二级入口）。
    pub const ALL: [Tab; 4] = [Tab::Home, Tab::Filters, Tab::Rules, Tab::Settings];

    pub fn label(self, lang: Lang) -> &'static str {
        match self {
            Tab::Home => t(lang, "主页", "Home"),
            Tab::Filters => t(lang, "过滤列表", "Filters"),
            Tab::Rules => t(lang, "规则", "Rules"),
            Tab::Settings => t(lang, "设置", "Settings"),
        }
    }

    /// 页签图标（Go 为 Blueprint `circle/filter/code/settings` 四枚；这里按页语义各画一枚）。
    pub fn icon(self) -> ui::TabIcon {
        match self {
            Tab::Home => ui::TabIcon::Status,
            Tab::Filters => ui::TabIcon::Filter,
            Tab::Rules => ui::TabIcon::Code,
            Tab::Settings => ui::TabIcon::Settings,
        }
    }
}

/// 托盘/唤醒「显示窗口」的后续帧兜底状态（见 `show_window` / `poll_pending_show`）。
///
/// 为什么需要：`show_window` 同帧发 `Visible(true)+Minimized(false)+Focus` 后，
/// `ViewportCommand` 要等 `logic` 返回才由 eframe/egui-winit 应用；再下一逻辑帧才有机会
/// 观察真实结果并补发 Focus / 做 Win32 原生兜底（隐藏时靠 `ctx.request_repaint()` 唤醒）。
struct PendingShow {
    /// 本进程主窗口 HWND（`None` = 离屏测试/窗口尚未就绪，只做延迟 Focus，不调 Win32）。
    hwnd: Option<isize>,
    started: Instant,
    next_at: Instant,
    attempts: u32,
    /// 达标后连续确认的帧数（≥2 才收尾，防止刚恢复又被系统/后续命令抢回）。
    confirmations: u32,
    last: Option<tray_show::ShowState>,
    actions: tray_show::NativeActions,
}

/// `ZEN_DEBUG_TRAY_SELFTEST=1` 自测状态机阶段（仅 `--debug-instance` 生效）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelftestPhase {
    /// 等窗口就绪稳定。
    WaitReady,
    /// 已原生最小化，等一帧观察最小化态。
    MinimizeObserved,
    /// 已把 `TrayAction::Show` 放进托盘队列，等恢复后观察。
    AfterMinimizeShown,
    /// 已 `hide_to_tray`，等一帧观察隐藏态。
    HideObserved,
    /// 已把 `TrayAction::Show` 放进托盘队列，等恢复后观察。
    AfterHideShown,
    /// 再等 1.5s 复核仍在前台且无 TOPMOST。
    FinalWait,
    Done,
}

/// 调试自测状态机（`app.rs::tray_selftest_step`）。只记录 Win32 原生观测值与 PASS/FAIL 结论。
struct TraySelftest {
    phase: SelftestPhase,
    next_at: Instant,
    minimize_before: Option<tray_show::ShowState>,
    minimize_after: Option<tray_show::ShowState>,
    hide_before: Option<tray_show::ShowState>,
    hide_after: Option<tray_show::ShowState>,
    final_state: Option<tray_show::ShowState>,
    minimize_ok: bool,
    hide_ok: bool,
    final_ok: bool,
    note: String,
}

impl TraySelftest {
    fn new() -> Self {
        Self {
            phase: SelftestPhase::WaitReady,
            // 等窗口创建 + 首帧绘制 + 托盘就绪后再开始（≈2s）。
            next_at: Instant::now() + Duration::from_millis(2000),
            minimize_before: None,
            minimize_after: None,
            hide_before: None,
            hide_after: None,
            final_state: None,
            minimize_ok: false,
            hide_ok: false,
            final_ok: false,
            note: String::new(),
        }
    }
}

/// eframe 应用。
pub struct GuiApp {
    backend: Arc<dyn Backend>,
    rt: tokio::runtime::Handle,
    queue: Arc<Mutex<VecDeque<UiMsg>>>,
    pub(crate) tab: Tab,
    /// 上一帧所在页签（进入设置页时强制重读证书库状态）。
    last_tab: Tab,
    view: AppView,
    status: ui::status::StatusPage,
    rules: ui::rules::RulesPage,
    filters: ui::filters::FiltersPage,
    logs: ui::logs::LogsPage,
    settings: ui::settings::SettingsPage,
    message: Option<Message>,
    /// 右下角非阻塞通知队列（最多 3 条、4 秒后淡出；关键事件都走这里）。
    toasts: toast::ToastQueue,
    /// 上一次看到的列表更新状态（BUG-22：只在"完成/失败"那一刻弹一次 toast）。
    last_list_update: Option<crate::backend::ListUpdateState>,
    fonts_ok: bool,
    /// 页头 20×20 彩色盾牌图标（2026-12-16 用户令：白色矢量盾牌换成新彩色盾牌）。
    header_icon: egui::TextureHandle,
    /// 当前界面主题偏好（启动时从 `ui.theme` 读，切换时写回配置）。
    theme: UiTheme,
    last_refresh: Instant,
    dirty: bool,
    /// 系统托盘（创建失败为 None ⇒ 关窗退回"直接退出"的老行为）
    tray: Option<Tray>,
    /// `--quit` 退出事件（GUI 启动时创建的命名事件，见 `crate::quit`）
    quit: Option<QuitWatch>,
    /// 另一个实例的唤醒请求（GUI 启动时创建，见 `crate::instance`）
    wake: Option<WakeWatch>,
    /// 窗口是否已隐藏到托盘（隐藏期间 eframe 只跑 logic、不跑绘制）
    hidden: bool,
    /// 本进程主窗口 HWND（每帧 `logic` 从 `eframe::Frame` 的 `HasWindowHandle` 取；
    /// 离屏测试 / 无窗口时为 None，此时所有 Win32 兜底安全跳过）。
    window_hwnd: Option<isize>,
    /// 最近一帧 winit 缓存的窗口状态 `(has_focus, is_visible, is_minimized)`，仅日志/自测用。
    last_winit_state: Option<(bool, bool, bool)>,
    /// 托盘/唤醒「显示窗口」的后续帧兜底（延迟 Focus + Win32 恢复/置前，成功后清除）。
    pending_show: Option<PendingShow>,
    /// 是否 `--debug-instance` 启动（调试实例；仅影响日志与自测门控，不改变其它行为）。
    debug_instance: bool,
    /// `ZEN_DEBUG_TRAY_SELFTEST=1` 自测状态机（仅 `--debug-instance` 启用；默认 None）。
    tray_selftest: Option<TraySelftest>,
    /// 点「启动」后要复核一次根证书库：缺失/读取失败 ⇒ 必须出提示（不再静默）。
    /// 用户口径 2026-12-13：「点启动的时候，会检测系统证书吗？…手动删除证书也没有任何提示」。
    ca_check_after_start: bool,
    /// 第 2 条（m01179）：窗口状态调试记录开关。**默认关闭**，不产生任何高频记录；
    /// 开启后只在"状态发生变化"时写一行日志（最小间隔 1 秒），且仅当窗口真实存在。
    /// 开启方式：`ZEN_DEBUG_WINDOW_STATE=1` 启动，或设置页调试复选框（运行时切换）。
    /// 2026-12-11 对齐原版: 调试诉求 = 只有存在窗口状态时才记录。
    pub window_state_debug: bool,
    /// 上一次记录的窗口状态（visible/minimized/focused/hidden_to_tray），用于去重。
    last_window_state: Option<(bool, bool, bool, bool)>,
    /// 上一次写日志的时刻（毫秒），用于 1 秒节流。
    last_window_log_ms: u64,
    /// 已进入退出流程：不再拦截关闭请求，避免退出被自己挡住
    quitting: bool,
    /// 首启引导窗是否还开着（首次运行且用户尚未关闭时 true）
    intro: bool,
}

impl GuiApp {
    /// eframe 入口用。
    ///
    /// `debug_instance`＝命令行 `--debug-instance`（调试实例）。只用于门控托盘自测钩子与日志，
    /// 不改变正常启动的任何行为（正常实例该参数为 false）。
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        backend: Arc<dyn Backend>,
        rt: tokio::runtime::Handle,
        start_on_launch: bool,
        fonts_ok: bool,
        debug_instance: bool,
    ) -> Self {
        let mut app = Self::from_parts(&cc.egui_ctx, backend, rt, start_on_launch, fonts_ok);
        // 托盘与 `--quit` 通道只在真实 GUI 进程里创建（离屏测试走 from_parts，不碰通知区）。
        app.attach_platform(cc.egui_ctx.clone());
        app.debug_instance = debug_instance;
        let selftest_env = std::env::var("ZEN_DEBUG_TRAY_SELFTEST")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if selftest_env {
            if debug_instance {
                // 只在调试实例生效：自动走 最小化→托盘显示、隐藏到托盘→托盘显示 两场景。
                app.tray_selftest = Some(TraySelftest::new());
                zen_core::zlog_info!(
                    "托盘自测：ZEN_DEBUG_TRAY_SELFTEST=1 已启用（仅 --debug-instance；约 2s 后自动执行最小化→显示、隐藏→显示两场景）"
                );
            } else {
                zen_core::zlog_warn!(
                    "托盘自测：ZEN_DEBUG_TRAY_SELFTEST=1 已设置但未带 --debug-instance，已忽略（自测只在调试实例生效，不碰正式实例窗口）"
                );
            }
        }
        // 证书库实际状态：启动即做一次只读查询（界面以库为准，不看配置标志）。
        app.request_ca_store_refresh(&cc.egui_ctx);
        // 更新策略=启动检查：延迟 10 秒检查一次（同 Go 启动后后台检查、不拦启动）。
        app.spawn_startup_update_check(&cc.egui_ctx);
        app
    }

    /// 与 eframe 解耦的构造（离屏测试也用这条路径）。
    pub fn from_parts(
        ctx: &egui::Context,
        backend: Arc<dyn Backend>,
        rt: tokio::runtime::Handle,
        start_on_launch: bool,
        fonts_ok: bool,
    ) -> Self {
        // 初始 show_logs=false（StatusPage::default）：不从日志环取运行日志。
        let view = Self::make_view(&backend, fonts_ok, false);
        // 先取首启标记（`backend` 随后会被 move 进结构体）。
        let intro = backend.config().first_launch();
        let header_icon = load_header_icon(ctx);
        // 主题：从配置读（缺失/未知都回落 Auto），首帧前就应用，避免先闪一帧默认色。
        let theme = backend.config().ui_theme();
        let mut app = Self {
            rules: ui::rules::RulesPage::new(&view),
            settings: ui::settings::SettingsPage::new(&view),
            status: ui::status::StatusPage::new(),
            filters: ui::filters::FiltersPage::new(),
            logs: ui::logs::LogsPage::new(),
            tab: Tab::Home,
            last_tab: Tab::Home,
            view,
            message: None,
            toasts: toast::ToastQueue::new(),
            last_list_update: None,
            fonts_ok,
            header_icon,
            theme,
            last_refresh: Instant::now(),
            dirty: false,
            backend,
            rt,
            queue: Arc::new(Mutex::new(VecDeque::new())),
            tray: None,
            quit: None,
            wake: None,
            hidden: false,
            window_hwnd: None,
            last_winit_state: None,
            pending_show: None,
            debug_instance: false,
            tray_selftest: None,
            ca_check_after_start: false,
            window_state_debug: std::env::var("ZEN_DEBUG_WINDOW_STATE")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            last_window_state: None,
            last_window_log_ms: 0,
            quitting: false,
            // 只在"新装"时弹：配置文件由本进程首次创建 ⇒ first_launch()=true。
            intro,
        };
        crate::theme::apply(ctx, theme);
        app.refresh();
        if start_on_launch {
            app.spawn_start(ctx);
        }
        app
    }

    /// 2026-12-16 dup-ops L2a：`include_logs` 仅当主页二级入口「日志页」可见（`show_logs`）时
    /// 才取 `log::recent(500)`；旧实现每 400ms 无条件取 500 行并 clone 进 `AppView`。
    fn make_view(backend: &Arc<dyn Backend>, fonts_ok: bool, include_logs: bool) -> AppView {
        let config = backend.config().snapshot();
        let lang = Lang::from_locale(&config.locale);
        let stats = backend.stats();
        AppView {
            snap: stats.snapshot(),
            port: backend.port(),
            backend_kind: backend.kind(),
            lang,
            config,
            log_lines: if include_logs {
                zen_core::log::recent(500)
            } else {
                Vec::new()
            },
            requests: stats.recent(200),
            fonts_ok,
            list_update: backend.list_update_state(),
        sync: backend.sync_state(),
        }
    }

    fn refresh(&mut self) {
        self.view = Self::make_view(&self.backend, self.fonts_ok, self.status.show_logs);
        self.last_refresh = Instant::now();
        // BUG-22：列表后台更新完成/失败时主动告知一次（不阻塞界面、不重复刷屏）。
        if let Some((kind, text)) =
            list_update_toast(self.view.lang, &self.last_list_update, &self.view.list_update)
        {
            if kind == ToastKind::Error {
                zen_core::log::write("WARN", &format!("list update failed (shown in UI): {text}"));
            }
            self.toasts.push(kind, text);
        }
        self.last_list_update = self.view.list_update.clone();
    }

    /// 测试用：最新一条界面提示文案。
    #[cfg(test)]
    pub fn message_text(&self) -> Option<&str> {
        self.message.as_ref().map(|m| m.text.as_str())
    }

    /// 测试用：当前 toast 队列里的文案（按显示顺序）。
    #[cfg(test)]
    pub fn toast_texts(&self) -> Vec<String> {
        self.toasts.texts()
    }

    /// 一帧的 UI 绘制（`eframe::App::ui` 与离屏测试共用）。
    ///
    /// egui 0.38 起 eframe 把根 `Ui` 直接交给 App，面板一律
    /// `TopBottomPanel/CentralPanel::show(ui, ..)`（依据：registry
    /// `eframe-0.38.0/src/epi.rs` 的 `fn ui(&mut self, ui: &mut egui::Ui, ..)`、
    /// `egui-0.38.0/src/containers/panel.rs:425,1370`）。
    pub fn draw(&mut self, ui: &mut egui::Ui) {
        // 防御: ctx 后续要在闭包里与 &mut self 同时存活，故先克隆句柄（Context 内部是 Arc）
        // | 依据: egui-0.38.0/src/context.rs:66 (pub struct Context(Arc<RwLock<ContextImpl>>))
        // | 移除: 页面函数不再经由闭包写 self 时
        let ctx = ui.ctx().clone();
        // 主题每帧应用是幂等的；放这里保证任何来源（设置页/配置热改）都在下一帧生效。
        crate::theme::apply(&ctx, self.theme);
        self.drain();

        // 设置页：每次进入都重读证书库实际状态（安装/卸载完成后 handler 也会置 Unknown）。
        // 界面状态以库为准；配置里的 `caInstalled` 只是动作写下的缓存。
        if self.tab == Tab::Settings && self.last_tab != Tab::Settings {
            self.settings.ca_store = CaStoreState::Unknown;
        }
        self.last_tab = self.tab;
        if self.tab == Tab::Settings && self.settings.ca_store == CaStoreState::Unknown {
            self.request_ca_store_refresh(&ctx);
        }
        // 点「启动」后的证书复核：不管当前在哪个页签都查（用户口径 2026-12-13）。
        if self.ca_check_after_start && self.settings.ca_store == CaStoreState::Unknown {
            self.request_ca_store_refresh(&ctx);
        }

        let overdue = self.last_refresh.elapsed() >= Duration::from_millis(400);
        if self.dirty || overdue {
            self.refresh();
            self.dirty = false;
        }
        // 状态页计数需要持续刷新：500ms 一次（需求明确要求）。
        ctx.request_repaint_after(Duration::from_millis(500));

        // 主页二级入口快捷键：Ctrl+L 打开/关闭「运行日志＋全部请求日志」（原版没有独立日志页，
        // 但日志功能不能丢——页签只有 4 个，入口放在主页右上链接 + 这个快捷键）。
        // 文本框有焦点时不抢键：规则编辑器/输入框里按 Ctrl+L 只应作用于文本。
        if !ctx.egui_wants_keyboard_input()
            && ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::L))
        {
            self.tab = Tab::Home;
            self.status.show_logs = !self.status.show_logs;
            // 2026-12-16 dup-ops L2a：日志入口开/关当帧刷新视图——打开立刻看到最新日志
            // （不等下一次 400ms 周期），关闭立刻释放 `log_lines`；不改变 400ms/500ms 节奏。
            self.refresh();
        }

        egui::Panel::top("zen_header").show(ui, |ui| self.header(ui));

        // 顶部页签栏：页头之下、内容之上，**横向铺满**——内容区宽度按页签数 4 等分，
        // 每格一个页签、图标+文字在格内居中，右侧不留空白带。
        // 2026-12-12 用户令（界面清单①）：旧实现「按文字宽度自适应、左侧紧凑排列」，450px
        // 客户区实测页签只占 x=8..291（284px），右缘到窗口右缘空 158px；改等宽通栏后铺满
        // x=8..441。通栏均分本就是 `ui::tab_button` 的既定几何契约（见 `ui/mod.rs` 该函数文档）。
        egui::Panel::top("zen_tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                let gap = 6.0;
                ui.spacing_mut().item_spacing.x = gap;
                // 4 格 + 3 个 6px 间隙正好吃掉可用宽度：450 客户区下 Panel 左右内边距各 8px，
                // 可用宽 434 ⇒ 每格 (434-18)/4 = 104px。窗口最小宽 420（main.rs:782）时每格
                // 96px，仍大于最长页签内容「过滤列表」的 66px（图标 11 + 间隙 3 + 文字 52）。
                let slot = ((ui.available_width() - gap * (Tab::ALL.len() as f32 - 1.0))
                    / Tab::ALL.len() as f32)
                    .max(0.0);
                for tab in Tab::ALL {
                    let text = tab.label(self.view.lang);
                    if ui::tab_button(ui, self.tab == tab, text, tab.icon(), slot).clicked() {
                        // 切页签时退出主页二级入口（日志页）：页签语义保持"主页＝运行态"。
                        self.tab = tab;
                        if self.status.show_logs {
                            self.status.show_logs = false;
                            // 2026-12-16 dup-ops L2a：关闭日志入口后下一帧刷新并按需释放 log_lines。
                            self.dirty = true;
                        }
                    }
                }
            });
        });

        if let Some(msg) = &self.message {
            let mut dismiss = false;
            egui::Panel::top("zen_message_bar").show(ui, |ui| {
                ui.horizontal(|ui| {
                    crate::ui::note(ui, msg);
                    if ui
                        .small_button("×")
                        .on_hover_text(t(self.view.lang, "关闭提示", "Close notification"))
                        .clicked()
                    {
                        dismiss = true;
                    }
                });
            });
            if dismiss {
                self.message = None;
            }
        }

        // 页面渲染时把动作收集到局部 vec，闭包结束后统一执行（避免持锁/重入）。
        let mut ops: Vec<Action> = Vec::new();

        // 底部「启动/停止」按钮：几何按 **Go 原版截图像素实测**（2026-12-12 重量，
        // 17 张 `测试临时\ui-authority-20261211\*.png` 里 13 张可测，明暗两主题一致）：
        //   · 可见按钮＝**外框 434×40**，位于 x=8..441、y=622..661（450×670 客户区）；
        //   · 外框内壁是 **1px 边框**（明 #3466ab / 暗 #417fd7），内部填充 432×38，圆角 0。
        //     这 1px 是 **Blueprint `<Button>` 的默认边框**，不是本工程加的装饰：
        //     `zen-desktop/frontend/src/components/StartStopButton/index.tsx` 用的是 Blueprint
        //     Button，`index.css:1-3` 只约束 `border-radius: 0 !important`；
        //   · 故左右各 8px 留白、外框下沿到窗口底 8px（gap 从外框算，不是从填充块算）；
        //   · 填充色沿用 `pal.primary`（Go #2d72d2 / 本工程 #2b6ecb）；边框色按 Go 实测取。
        // 旧实现在 x=0..449 / y=624..663 通栏 40px 且无边框，左右贴边、底边离窗口底 6px
        // ⇒ 与 Go 三面都不符，且比原版四周各小 1px。
        //
        // 必须是**真正占位的 bottom panel**，不能再用浮层：浮层画在 CentralPanel 内容之上，
        // 内容区最后一段既看不见也滚不到（用户截图：蓝色浮层从中间一直铺到底部，把设置页
        // 内容盖住）。bottom panel 让 CentralPanel 自动让出高度，各页滚动区能滚到最后一行。
        // panel 高 47 = 按钮 38 + 底部留白 9 ⇒ 按钮填充顶边 = 670−47 = 623（与 Go 一致）。
        // 创建顺序：页签栏在前、本 panel 在后 ⇒ 本 panel 排在页签栏**上方**。
        let stop_pal = crate::theme::palette_of(ui);
        egui::Panel::bottom("zen_startstop")
            .frame(
                egui::Frame::new()
                    .fill(stop_pal.bg)
                    .inner_margin(egui::Margin::same(0)),
            )
            .show(ui, |ui| {
                // Go 实测：外框 434×40（含 1px 边框）＋ 内部填充 432×38 ＋ 圆角 0。
                const OUTER_H: f32 = 40.0;
                // 用户令 2026-12-13：底部按钮铺满整宽、贴底（原 8px 侧缩 + 8px 下留白被否）。
                const SIDE_PAD: f32 = 0.0;
                const BELOW_PAD: f32 = 0.0;
                const BORDER: f32 = 1.0;
                let pal = crate::theme::palette_of(ui);
                // 边框色＝Go 原图逐行逐列取色（明 #3466ab / 暗 #417fd7）。这是 Blueprint
                // `<Button>` 的默认边框（见上方注释），不是本工程装饰，故按实测值取、不走配色表。
                let border = if pal.dark {
                    egui::Color32::from_rgb(0x41, 0x7f, 0xd7)
                } else {
                    egui::Color32::from_rgb(0x34, 0x66, 0xab)
                };
                let running = self.view.running();
                // 2026-12-15 用户令 m00001：订阅核对在后台静默跑，按钮只有启动/停止两态；
                // 点「启动」只做本地建引擎（缓存版规则毫秒级就绪），不再等订阅下载。
                let btn = ui::start_button(running);
                let label = ui::start_button_label(self.view.lang, btn);
                ui.spacing_mut().item_spacing = egui::vec2(0.0, 0.0);
                // 先按整行占位（面板高只由 OUTER_H+BELOW_PAD 决定 = 48 ⇒ 外框顶边 = 670−48
                // = 622），再横向内缩 SIDE_PAD 取外框：450 客户区下即 x=8..441（宽 434）。
                let (row, _) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), OUTER_H),
                    egui::Sense::hover(),
                );
                let outer = row.shrink2(egui::vec2(SIDE_PAD, 0.0));
                let resp = ui.interact(
                    outer,
                    ui.id().with("zen_startstop_btn"),
                    egui::Sense::click(),
                );
                let painter = ui.painter();
                let fill = if resp.is_pointer_button_down_on() {
                    pal.primary.gamma_multiply(0.86)
                } else if resp.hovered() {
                    pal.primary.gamma_multiply(1.12)
                } else {
                    pal.primary
                };
                // 先铺边框色整块、再用填充色盖住内壁 1px ⇒ 四周各 1px 边框（圆角 0，
                // 与 Go 的 `border-radius: 0 !important` 一致）。
                painter.rect_filled(outer, egui::CornerRadius::ZERO, border);
                painter.rect_filled(outer.shrink(BORDER), egui::CornerRadius::ZERO, fill);
                let font = egui::FontId::proportional(16.0);
                // Blueprint `--bp-intent-primary-foreground`＝#ffffff（tokens.css:19）。
                const FG: egui::Color32 = egui::Color32::WHITE;
                painter.text(
                    outer.center(),
                    egui::Align2::CENTER_CENTER,
                    label,
                    font,
                    FG,
                );
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if resp.clicked() {
                    ops.push(if running { Action::Stop } else { Action::Start });
                }
                // 底部留白 9px（Go 实测：填充块下沿 y=660 到窗口底 y=669 正好 9px）。
                ui.allocate_space(egui::vec2(ui.available_width(), BELOW_PAD));
            });
        egui::CentralPanel::default().show(ui, |ui| {
            match self.tab {
                Tab::Home => {
                    let logs_was_open = self.status.show_logs;
                    ui::status::show(ui, &self.view, &mut self.status, &mut self.logs, &mut ops);
                    // 2026-12-16 dup-ops L2a：二级入口「← 返回主页」把 show_logs 置 false；
                    // 置 dirty 让下一帧 refresh 释放 log_lines（打开路径在 Ctrl+L 处已同帧刷新）。
                    if logs_was_open && !self.status.show_logs {
                        self.dirty = true;
                    }
                }
                Tab::Filters => {
                    ui::filters::show(ui, &self.view, &mut self.filters, &mut ops, &self.backend)
                }
                Tab::Rules => ui::rules::show(ui, &self.view, &mut self.rules, &mut ops, &self.backend),
                Tab::Settings => {
                    ui::settings::show(ui, &self.view, &mut self.settings, &mut ops, &self.backend)
                }
            }
        });
        // 首次启动引导（对齐 Go `frontend/src/App.tsx:60-64` 的 Intro 屏）：
        // 只在新装（配置文件由本进程创建，`ConfigStore::first_launch()`）时弹一次，
        // 不静默改用户信任库——是否装根证书由用户在这里点。
        if self.intro {
            self.draw_intro(&ctx, &mut ops);
        }
        self.run_ops(ops, &ctx);
        // 通知画在最上层（Area 自带 Order::Foreground），不阻挡底下的操作。
        // 配色跟随用户主题偏好（与 BUG-24 引导窗同一取色口径，不用 egui 当帧解析结果）。
        self.toasts.show(
            &ctx,
            &crate::theme::palette_for(self.theme, ctx.theme()),
            self.view.lang,
        );
    }

    /// 首启引导窗：说明 + 根证书安装入口。
    fn draw_intro(&mut self, ctx: &egui::Context, ops: &mut Vec<Action>) {
        let lang = self.view.lang;
        // BUG-24：显式用当前主题调色板构造窗口 Frame，不再依赖 egui 默认 Window frame
        // （默认 frame 读 ctx style；改前证据：深色页面下浅底深字的截图，
        //  存于本地测试临时目录，不随仓库分发）。
        let pal = crate::theme::palette_for(self.theme, ctx.theme());
        let mut window_style = ctx.style_of(ctx.theme()).as_ref().clone();
        window_style.visuals = pal.visuals();
        let window_frame = egui::Frame::window(&window_style).fill(pal.window);
        // Go .bp6-dialog-header：浅 #ffffff / 深 #2f343c（blueprint.css:5743/5777）。
        let title_frame = egui::Frame::window(&window_style).fill(pal.window_header);
        let mut open = true;
        egui::Window::new(t(lang, "欢迎使用 Zen（首次启动）", "Welcome to Zen (first run)"))
            .collapsible(false)
            .resizable(false)
            .frame(window_frame)
            .title_frame(title_frame)
            .open(&mut open)
            .show(ctx, |ui| {
                // 窗口内容整体套用调色板：文字、按钮、链接都走 Go 值（不继承可能错位的 ctx 样式）。
                *ui.visuals_mut() = pal.visuals();
                ui.label(t(
                    lang,
                    "Zen 通过本地代理拦截广告与跟踪器，界面与代理都在这一个进程里。",
                    "Zen blocks ads and trackers through a local proxy; the UI and the proxy run in this same process.",
                ));
                ui.add_space(6.0);
                ui.label(t(
                    lang,
                    "要过滤 HTTPS 站点，需要把 Zen 的本地根证书装进「当前用户」信任库：",
                    "To filter HTTPS sites, install Zen's local root certificate into the Current User trust store:",
                ));
                let ca_line = match &self.settings.ca_store {
                    CaStoreState::Installed => t(
                        lang,
                        "● 根证书已安装（证书库实际状态）",
                        "● Root certificate installed (actual certificate store state)",
                    )
                    .to_string(),
                    CaStoreState::NotInstalled => t(
                        lang,
                        "○ 根证书尚未安装（HTTPS 站点会报证书错误）",
                        "○ Root certificate not installed (HTTPS sites will show certificate errors)",
                    )
                    .to_string(),
                    CaStoreState::Error(err) => crate::trf!(lang, "⚠ 读取证书库状态失败：{}", "⚠ Failed to read the certificate store: {}", err),
                    CaStoreState::Unknown | CaStoreState::Checking => t(
                        lang,
                        "… 正在读取根证书库状态",
                        "… Reading the root certificate store",
                    )
                    .to_string(),
                };
                ui.label(
                    egui::RichText::new(ca_line).small(),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(t(
                            lang,
                            "安装根证书并开始",
                            "Install root certificate and get started",
                        ))
                        .clicked()
                    {
                        ops.push(Action::InstallCa);
                        self.intro = false;
                    }
                    if ui.button(t(lang, "稍后再说", "Maybe later")).clicked() {
                        self.intro = false;
                    }
                });
                ui.label(
                    egui::RichText::new(t(
                        lang,
                        "随时可在「设置 → 根证书」里安装或卸载。",
                        "You can install or remove it at any time in Settings → Root Certificate.",
                    ))
                        .weak()
                        .small(),
                );
            });
        if !open {
            self.intro = false;
        }
    }

    fn header(&self, ui: &mut egui::Ui) {
        let pal = crate::theme::palette_of(ui);
        ui.horizontal(|ui| {
            // 对齐原版 `AppHeader/index.tsx` 布局：左＝盾牌 logo 20×20 + 「ZEN」（粗体、深色），
            // 右＝「❤ 捐赠」（心形 `#bf3989`、文字深色、非按钮底色）。2026-12-11 对齐原版: 13-settings-light-restored.png
            // 2026-12-16 用户令：盾牌 logo 从白色矢量盾牌换成新彩色盾牌（assets/zen_header_64.png）。
            let icon_min = ui.cursor().min;
            let icon_rect = egui::Rect::from_min_size(
                egui::pos2(icon_min.x, icon_min.y - 2.0),
                egui::vec2(20.0, 20.0),
            );
            ui.painter().image(
                self.header_icon.id(),
                icon_rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
            ui.add_space(26.0);
            ui.label(
                egui::RichText::new("ZEN")
                    .strong()
                    .size(15.0)
                    .color(pal.text),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // 捐赠：像素测自原版头部——心形 `#bf3989`、文字 `#1c2127`、无按钮底色，
                // 点击打开原版同一捐赠页（`constants/urls.ts:6` OPEN_COLLECTIVE）。
                let (rect, resp) =
                    ui.allocate_exact_size(egui::vec2(58.0, 22.0), egui::Sense::click());
                // egui 默认字体无 emoji（❤ 会渲染成豆腐块）⇒ 心形用矢量自绘：
                // 两个圆 + 一个下三角，颜色取原版实测 `#bf3989`。
                let painter = ui.painter();
                let pink = crate::theme::role::DONATE_PINK;
                let hx = rect.right() - 44.0;
                let hy = rect.center().y - 1.0;
                let r = 3.4;
                painter.circle_filled(egui::pos2(hx - r * 0.75, hy - r * 0.45), r, pink);
                painter.circle_filled(egui::pos2(hx + r * 0.75, hy - r * 0.45), r, pink);
                painter.add(egui::Shape::convex_polygon(
                    vec![
                        egui::pos2(hx - r * 1.55, hy - r * 0.05),
                        egui::pos2(hx + r * 1.55, hy - r * 0.05),
                        egui::pos2(hx, hy + r * 1.95),
                    ],
                    pink,
                    egui::Stroke::NONE,
                ));
                painter.text(
                    egui::pos2(rect.right() - 20.0, rect.center().y),
                    egui::Align2::CENTER_CENTER,
                    t(self.view.lang, "捐赠", "Donate"),
                    egui::FontId::proportional(13.0),
                    pal.text,
                );
                if resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if resp.clicked() {
                    let _ = crate::open_url::open_url("https://opencollective.com/irbis-sh", self.view.lang);
                }
            });
        });
    }

    /// 消费后台任务消息。
    fn drain(&mut self) {
        let lang = self.view.lang;
        let mut msgs: Vec<UiMsg> = Vec::new();
        {
            let mut queue = self.queue.lock();
            while let Some(msg) = queue.pop_front() {
                msgs.push(msg);
            }
        }
        for msg in msgs {
            match msg {
                UiMsg::Started(port) => {
                    self.message = None;
                    self.toasts.push(
                        ToastKind::Success,
                        crate::trf!(lang, "代理已启动：127.0.0.1:{}", "Proxy started: 127.0.0.1:{}", port),
                    );
                    self.dirty = true;
                }
                UiMsg::Stopped => {
                    self.message = None;
                    self.toasts.push(
                        ToastKind::Success,
                        t(lang, "代理已停止", "Proxy stopped"),
                    );
                    self.dirty = true;
                }
                UiMsg::Reloaded => {
                    self.message = None;
                    // BUG-22：缓存版已生效，联网更新在后台跑；文案如实反映"已可用 + 正在更新"。
                    self.toasts.push(
                        ToastKind::Success,
                        t(
                            lang,
                            "规则已重新载入（缓存版），正在后台更新列表…",
                            "Rules reloaded (cached version); updating lists in the background…",
                        ),
                    );
                    self.dirty = true;
                }
                UiMsg::SystemProxy(on) => {
                    self.status.system_proxy = on;
                    self.message = None;
                    self.toasts.push(
                        ToastKind::Success,
                        if on {
                            t(lang, "已开启系统代理", "System proxy enabled")
                        } else {
                            t(lang, "已关闭系统代理", "System proxy disabled")
                        },
                    );
                    self.dirty = true;
                }
                UiMsg::Autostart(on) => {
                    // 开关状态以操作结果为准；初始值来自注册表（见 ui/settings.rs）。
                    self.settings.autostart = on;
                    self.settings.autostart_error = None;
                    self.message = Some(Message::ok(if on {
                        t(lang, "已开启开机自启", "Autostart enabled")
                    } else {
                        t(lang, "已关闭开机自启", "Autostart disabled")
                    }));
                }
                UiMsg::CaInstalled => {
                    self.dirty = true;
                    // 实际状态以证书库为准：动作成功后重新查库（配置标志仅缓存）。
                    self.settings.ca_store = CaStoreState::Unknown;
                    if let Err(e) = self.backend.config().set_ca_installed(true) {
                        self.toasts.push(
                            ToastKind::Error,
                            crate::trf!(lang, "证书已安装，但写入配置失败：{}", "Certificate installed, but saving the setting failed: {}", e),
                        );
                    } else {
                        self.toasts.push(
                            ToastKind::Success,
                            t(
                                lang,
                                "证书已安装到当前用户根证书存储",
                                "Certificate installed into the current user's root store",
                            ),
                        );
                    }
                }
                UiMsg::CaUninstalled => {
                    self.dirty = true;
                    self.settings.ca_store = CaStoreState::Unknown;
                    if let Err(e) = self.backend.config().set_ca_installed(false) {
                        self.toasts.push(
                            ToastKind::Error,
                            crate::trf!(lang, "证书已卸载，但写入配置失败：{}", "Certificate removed, but saving the setting failed: {}", e),
                        );
                    } else {
                            self.toasts.push(
                                ToastKind::Success,
                                t(
                                    lang,
                                    "证书已从当前用户根证书存储卸载",
                                    "Certificate removed from the current user's root store",
                                ),
                            );
                    }
                }
                UiMsg::CaStore(result) => {
                    self.settings.ca_store = match result {
                        Ok(true) => CaStoreState::Installed,
                        Ok(false) => CaStoreState::NotInstalled,
                        Err(err) => CaStoreState::Error(err),
                    };
                    // 启动动作触发的复核：缺失/读取失败必须当场提示（日志 + toast）。
                    if std::mem::take(&mut self.ca_check_after_start) {
                        match &self.settings.ca_store {
                            CaStoreState::NotInstalled => {
                                zen_core::zlog_warn!(
                                    "启动检查：当前用户根证书库中未找到 Zen 根证书（HTTPS 解密不可用）"
                                );
                                self.toasts.push(
                                    ToastKind::Error,
                                    t(
                                        lang,
                                        "未检测到 Zen 根证书：HTTPS 站点会报证书错误。到「设置 → 根证书」安装后再试",
                                        "Zen root certificate not found: HTTPS sites will show certificate errors. Install it in Settings → Root Certificate and try again.",
                                    ),
                                );
                            }
                            CaStoreState::Error(err) => {
                                zen_core::zlog_warn!("启动检查：读取根证书库失败：{err}");
                                self.toasts.push(
                                    ToastKind::Error,
                                    crate::trf!(lang, "读取根证书库失败：{}", "Failed to read the root certificate store: {}", err),
                                );
                            }
                            _ => {}
                        }
                    }
                }
                UiMsg::UpdateChecked(check) => {
                    // 更新检查结果同时留在设置页（下帧仍可见）与 toast。
                    // i18n：按当前语言出文案（zh-CN/zh-TW 用 core 的中文状态；其余 10 语种英文回退，含暂存/下载失败状态）。
                    // selfupdate：失败（网络/无资产/无摘要/SHA 不符/磁盘）必须红色可见；已暂存/有新版不算失败。
                    let text = crate::ui::update_status_text(lang, &check);
                    let kind = if check.has_failure() {
                        ToastKind::Error
                    } else if check.is_staged() || check.update_available {
                        ToastKind::Success
                    } else {
                        ToastKind::Info
                    };
                    self.settings.update_result = Some(check);
                    self.message = None;
                    self.toasts.push(kind, text);
                }
                UiMsg::Error { op, msg } => {
                    // 失败必须显示，不静默
                    let text = crate::trf!(lang, "{}失败：{}", "{} failed: {}", op_label(lang, op), msg);
                    if op == "autostart" {
                        // 设置页自己的错误仍用顶部条（同时把复选框退回注册表真实值）。
                        self.message = Some(Message::err(text));
                        self.settings.refresh_autostart(lang);
                    } else {
                        // 其余关键事件走非阻塞 toast（右下角），不挡操作。
                        self.message = None;
                        self.toasts.push(ToastKind::Error, text);
                    }
                }
            }
        }
    }

    fn run_ops(&mut self, ops: Vec<Action>, ctx: &egui::Context) {
        let lang = self.view.lang;
        for op in ops {
            match op {
                Action::Start => self.spawn_start(ctx),
    Action::Stop => self.spawn_stop(ctx, "button"),
                Action::ReloadRules => self.spawn_reload(ctx),
                Action::SetSystemProxy(on) => self.spawn_system_proxy(ctx, on),
                Action::SetAutostart(on) => {
                    self.spawn_blocking_op(ctx, "autostart", move || {
                        crate::sysints::set_autostart(on, lang).map(|()| UiMsg::Autostart(on))
                    })
                }
                Action::InstallCa => {
                    let backend = self.backend.clone();
                    self.spawn_blocking_op(ctx, "install-ca", move || {
                        let pem = backend.ca_pem()?;
                        crate::sysints::install_ca(&pem, lang).map(|()| UiMsg::CaInstalled)
                    })
                }
                Action::UninstallCa => self.spawn_blocking_op(ctx, "uninstall-ca", move || {
                    crate::sysints::uninstall_ca(lang).map(|()| UiMsg::CaUninstalled)
                }),
                Action::RefreshCaStore => self.request_ca_store_refresh(ctx),
                Action::ClearRequestLog => {
                    self.backend.stats().clear_log();
                    self.dirty = true;
                }
                Action::CheckUpdate => {
                    let backend = self.backend.clone();
                    let queue = self.queue.clone();
                    let ctx = ctx.clone();
                    self.rt.spawn(async move {
                        let msg = match backend.check_for_update().await {
                            Ok(check) => UiMsg::UpdateChecked(check),
                            Err(e) => UiMsg::Error {
                                op: "check-update",
                                msg: format!("{e}"),
                            },
                        };
                        push_msg(&queue, &ctx, msg);
                    });
                }
                Action::OpenTab(tab) => {
                    self.tab = tab;
                    self.dirty = true;
                }
                Action::OpenUrl(url) => self.open_url(url),
                Action::SetLang(lang) => match self.backend.config().set_locale(lang.locale().to_string()) {
                    Ok(()) => {
                        // 提示文案用官方 settings.language.label 词条（12 语种均译）拼语言自称，
                        // 避免切到新语种后状态栏仍固定中文。
                        // 防御: 官方词表若缺语言名 key，只显示语言自称而不是空串/旧中文｜依据: 官方 v0.31.2 该 key 12 语种齐备（crates/zen-gui/src/i18n.rs 单测断言）｜移除: 官方词表校验改在编译期后
                        let switched = match crate::i18n::tr_key(lang, "settings.language.label") {
                            Some(label) => format!("{label}: {}", lang.display_name()),
                            None => lang.display_name().to_string(),
                        };
                        self.message = Some(Message::ok(switched));
                        self.dirty = true;
                    }
                    Err(e) => {
                        self.message = Some(Message::err(crate::trf!(lang, "保存语言设置失败：{}", "Failed to save the language setting: {}", e)));
                    }
                },
                Action::SetTheme(theme) => match self.backend.config().set_ui_theme(theme) {
                    Ok(()) => {
                        self.theme = theme;
                        let name = match theme {
                            UiTheme::Auto => t(lang, "跟随系统", "System"),
                            UiTheme::Light => t(lang, "浅色", "Light"),
                            UiTheme::Dark => t(lang, "深色", "Dark"),
                        };
                        self.message = Some(Message::ok(crate::trf!(lang, "界面主题已切换：{}（已保存到配置 ui.theme）", "Interface theme switched to {} (saved to ui.theme)", name)));
                        self.dirty = true;
                        ctx.request_repaint();
                    }
                    Err(e) => {
                        self.message = Some(Message::err(crate::trf!(lang, "保存主题设置失败：{}", "Failed to save the theme setting: {}", e)));
                    }
                },
                Action::OpenLink(url) => match crate::open_url::open_url(&url, lang) {
                    Ok(()) => self.toasts.push(
                        ToastKind::Success,
                        crate::trf!(lang, "已在浏览器打开：{}", "Opened in browser: {}", url),
                    ),
                    Err(err) => {
                        zen_core::log::write(
                            "WARN",
                            &format!("failed to open link ({url}): {err}"),
                        );
                        self.toasts.push(
                            ToastKind::Error,
                            crate::trf!(lang, "打开链接失败：{}", "Failed to open link: {}", err),
                        );
                    }
                },
                Action::Refresh => self.dirty = true,
                Action::Restart => self.spawn_restart(ctx),
            }
        }
    }

    /// 「更新策略」的启动检查：延迟 10 秒在后台跑一次，不拦启动。
    /// `Prompt`：只报告有新版；`Automatic`：有新版且校验凭据可得时下载+校验+暂存（不替换/不重启）；
    /// 与 zen-net 定时检查共用单飞锁 + 60s 短窗合并，同时到点也只发一轮请求、只下载一次。
    fn spawn_startup_update_check(&mut self, ctx: &egui::Context) {
        if !startup_update_check_enabled(self.view.config.update_policy) {
            return;
        }
        let backend = self.backend.clone();
        let queue = self.queue.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            tokio::time::sleep(Duration::from_secs(
                zen_core::update::AUTO_CHECK_INITIAL_DELAY_SECS,
            ))
            .await;
            let msg = match backend.check_for_update().await {
                Ok(check) => UiMsg::UpdateChecked(check),
                Err(e) => UiMsg::Error {
                    op: "startup-check-update",
                    msg: format!("{e}"),
                },
            };
            push_msg(&queue, &ctx, msg);
        });
    }

    /// 用系统默认浏览器打开 URL；失败落日志 + 红色 toast（禁止静默）。
    fn open_url(&mut self, url: &'static str) {
        match crate::open_url::open_url(url, self.view.lang) {
            Ok(()) => self.toasts.push(
                ToastKind::Success,
                t(
                    self.view.lang,
                    "已在浏览器打开更新日志 / 发布页",
                    "Opened the changelog / release page in your browser",
                ),
            ),
            Err(err) => {
                zen_core::log::write(
                    "WARN",
                    &format!("failed to open changelog ({url}): {err}"),
                );
                eprintln!("[warn] failed to open changelog ({url}): {err}");
                self.toasts.push(
                    ToastKind::Error,
                    crate::trf!(self.view.lang, "打开更新日志失败：{}", "Failed to open the changelog: {}", err),
                );
            }
        }
    }

    fn spawn_start(&mut self, ctx: &egui::Context) {
        // 2026-12-13 用户需求：点「启动」时复核一次根证书库——缺失或读取失败必须给提示，
        // 不再"删了证书也毫无反应"。结果在 `UiMsg::CaStore` 里消费（见 `drain`）。
        self.ca_check_after_start = true;
        self.settings.ca_store = CaStoreState::Unknown;
        let backend = self.backend.clone();
        let queue = self.queue.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            let msg = match backend.start().await {
                Ok(port) => {
                    // 与 Go `internal/app/app.go:245-255` 对齐：StartProxy 成功后**必然**
                    // 设置系统代理（PAC），失败则按 Go 语义回滚停止代理并报错。
                    // 2026-12-13 实测缺这一步 ⇒ 界面点"启动"后 PAC 一直不变（用户报障）。
                    match backend.set_system_proxy(true).await {
                        Ok(()) => UiMsg::Started(port),
                        Err(e) => {
                            zen_core::zlog_warn!(
                                "启动后设置系统代理失败：{e}（按 Go 语义回滚停止代理）"
                            );
                            let _ = backend.stop().await;
                            UiMsg::Error {
                                op: "system-proxy",
                                msg: format!("{e}"),
                            }
                        }
                    }
                }
                Err(e) => UiMsg::Error { op: "start-proxy", msg: format!("{e}") },
            };
            push_msg(&queue, &ctx, msg);
        });
    }

    /// `source` 只进日志：停止是"谁触发的"必须可查（用户令 2026-12-13：
    /// 实测启动成功 9 秒后被停掉，日志里查不出触发方）。
    fn spawn_stop(&self, ctx: &egui::Context, source: &'static str) {
        zen_core::zlog_info!("停止请求来源={source}");
        let backend = self.backend.clone();
        let queue = self.queue.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            let msg = match backend.stop().await {
                Ok(()) => {
                    // 与 Go `internal/app/app.go:298` 对齐：StopProxy 先 Clear 系统代理。
                    if let Err(e) = backend.set_system_proxy(false).await {
                        zen_core::zlog_warn!("停止后还原系统代理失败：{e}");
                    }
                    UiMsg::Stopped
                }
                Err(e) => UiMsg::Error { op: "stop-proxy", msg: format!("{e}") },
            };
            push_msg(&queue, &ctx, msg);
        });
    }

    fn spawn_reload(&self, ctx: &egui::Context) {
        let backend = self.backend.clone();
        let queue = self.queue.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            let msg = match backend.reload_rules().await {
                Ok(()) => UiMsg::Reloaded,
                Err(e) => UiMsg::Error { op: "reload-rules", msg: format!("{e}") },
            };
            push_msg(&queue, &ctx, msg);
        });
    }

    fn spawn_system_proxy(&self, ctx: &egui::Context, enable: bool) {
        let backend = self.backend.clone();
        let queue = self.queue.clone();
        let ctx = ctx.clone();
        self.rt.spawn(async move {
            let msg = match backend.set_system_proxy(enable).await {
                Ok(()) => UiMsg::SystemProxy(enable),
                Err(e) => UiMsg::Error { op: "system-proxy", msg: format!("{e}") },
            };
            push_msg(&queue, &ctx, msg);
        });
    }

    /// 阻塞型系统调用（注册表/证书）放到阻塞线程池，避免卡住绘制线程。
    fn spawn_blocking_op<F>(&self, ctx: &egui::Context, op: &'static str, f: F)
    where
        F: FnOnce() -> zen_core::Result<UiMsg> + Send + 'static,
    {
        let queue = self.queue.clone();
        let ctx = ctx.clone();
        self.rt.spawn_blocking(move || {
            let msg = match f() {
                Ok(msg) => msg,
                Err(e) => UiMsg::Error { op, msg: format!("{e}") },
            };
            push_msg(&queue, &ctx, msg);
        });
    }

    /// 只读查询用户 Root 库中「当前 CA」是否已安装（按指纹，不阻塞绘制线程）。
    fn spawn_ca_store_check(&self, ctx: &egui::Context) {
        let queue = self.queue.clone();
        let ctx = ctx.clone();
        let lang = self.view.lang;
        self.rt.spawn_blocking(move || {
            let result = crate::sysints::ca_installed(lang).map_err(|e| format!("{e}"));
            push_msg(&queue, &ctx, UiMsg::CaStore(result));
        });
    }

    /// 重读证书库实际状态（启动、进入设置页、安装/卸载后、手动刷新）。
    ///
    /// 已在查询中则跳过，避免连点/每帧重复派发 certutil 子进程。
    fn request_ca_store_refresh(&mut self, ctx: &egui::Context) {
        if self.settings.ca_store == CaStoreState::Checking {
            return;
        }
        self.settings.ca_store = CaStoreState::Checking;
        self.spawn_ca_store_check(ctx);
    }

    /// 创建托盘、唤醒通道与 `--quit` 退出事件。只在真实 GUI 进程（`GuiApp::new`）里调用：
    /// 离屏测试走 `from_parts`，不碰通知区/命名事件。
    fn attach_platform(&mut self, ctx: egui::Context) {
        match Tray::create(ctx) {
            Ok(tray) => {
                self.tray = Some(tray);
                zen_core::zlog_info!("托盘图标已创建");
            }
            Err(err) => {
                // 托盘失败不致命：关窗退回"直接退出"的老行为，主功能不受影响。
                zen_core::zlog_warn!("托盘图标创建失败（关窗将直接退出）：{err}");
                eprintln!("[warn] failed to create tray icon (closing the window will exit): {err}");
            }
        }
        // 唤醒事件：别的实例启动时用 `notify_existing()` 置位它，这里收到后显示窗口
        // （"再开一个"＝把已有窗口提到前台，而不是多开一个进程）。
        match WakeWatch::create() {
            Ok(watch) => self.wake = Some(watch),
            Err(err) => zen_core::zlog_warn!("唤醒通道创建失败（再开实例将无法唤回窗口）：{err}"),
        }
        match QuitWatch::create() {
            Ok(watch) => self.quit = Some(watch),
            Err(err) => zen_core::zlog_warn!("退出通道创建失败（--quit 将不可用）：{err}"),
        }
    }

    /// 每帧逻辑（窗口可见/隐藏都会跑）：`--quit` 轮询、唤醒轮询、托盘轮询、关窗拦截。
    ///
    /// 独立于 `draw` 的原因：窗口隐藏后 eframe 只调 `logic`、不调 `ui`
    /// （依据：eframe-0.38.0/src/native/glow_integration.rs:685-757 的 logic-only 路径），
    /// 托盘与 `--quit` 必须在隐藏期间仍然响应。
    pub fn tick(&mut self, ctx: &egui::Context) {
        // 0) 用户关窗（标题栏 X）：先于退出通道处理，把时序钉死。
        //    竞态（2026-12-09 实测复现）：窗口最小化/被完全遮挡时 eframe 只跑 logic、不排下一帧
        //    （可见时的 500ms 重绘请求写在 draw() 里），tick 停摆；这期间 `--quit` / 托盘"退出"
        //    置位的自动重置事件没人消费，一直滞留。用户随后点 X，这一次重绘才让 tick 跑起来——
        //    若先轮询退出通道，滞留的退出信号会先于关窗生效，表现就是"点关闭按钮直接退出进程"。
        if !self.quitting
            && self.tray.is_some()
            && ctx.input(|i| i.viewport().close_requested())
        {
            // CancelClose 必须与隐藏同一帧发出：不发的话 eframe 认定用户要关窗并退出
            // （依据：eframe-0.38.0/src/native/epi_integration.rs:346-415 handle_close_request）。
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            zen_core::zlog_info!("窗口关闭按钮：隐藏到托盘（不退出进程）");
            self.hide_to_tray(ctx);
            return;
        }

        // 1) 退出请求：另一个进程 `--quit` 置位了命名唤醒事件
        if !self.quitting {
            if let Some(quit) = &self.quit {
                if quit.poll() {
                    zen_core::zlog_info!("收到退出指令（--quit 命名事件）");
                    self.begin_quit(ctx);
                    return;
                }
            }
        }

        // 1.5) 上一次“显示窗口”的后续帧兜底（延迟重发 Focus + Win32 原生恢复/置前）。
        //      放在唤醒/托盘/自测之前：这些步骤可能再次调用 show_window，本帧新排队的
        //      ViewportCommand 必须等 logic 返回后由 eframe 应用，下一逻辑帧才做原生尝试。
        self.poll_pending_show(ctx);

        // 2) 另一个实例的唤醒请求：把窗口显示出来（不打断代理，等价 Go 侧把窗口提到前台）
        if self.wake.as_ref().map(WakeWatch::poll).unwrap_or(false) {
            zen_core::zlog_info!("收到另一个实例的唤醒请求，窗口已显示");
            self.show_window(ctx);
        }

        // 3) 托盘菜单/图标点击
        if let Some(action) = self.tray.as_ref().and_then(Tray::poll) {
            self.handle_tray_action(ctx, action);
        }

        // 3.6) 托盘自测钩子（仅 --debug-instance + ZEN_DEBUG_TRAY_SELFTEST=1 时有状态机）
        self.tray_selftest_step(ctx);

        // 3.5) 应用内空格键启停（对齐 Go `frontend/src/ProxyHotkey.tsx:10-18`：
        //      仅在窗口可见、且焦点不在输入框时生效，避免在规则/URL 输入框里打空格就启停代理）。
        if !self.hidden && !ctx.egui_wants_keyboard_input() && ctx.input(|i| i.key_pressed(egui::Key::Space)) {
            if self.backend.stats().is_running() {
                self.spawn_stop(ctx, "hotkey");
            } else {
                self.spawn_start(ctx);
            }
            self.dirty = true;
            ctx.request_repaint();
        }

        // 4) 逻辑心跳：窗口不可见（最小化/被完全遮挡）或已隐藏到托盘时，eframe 只跑 logic
        //    且不会主动排下一帧 —— 可见时靠 draw() 里那 500ms 请求。这里必须续约，否则
        //    tick 没有下一次运行机会，退出/唤醒/托盘事件被无限期拖延（实测：最小化后
        //    `--quit` 6 秒无任何反应、日志零新增；恢复可见后事件才被消费）。
        let visible = ctx.input(|i| i.viewport().visible()).unwrap_or(true);
        self.debug_record_window_state(ctx, visible);
        if self.hidden || !visible {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }

    /// 第 2 条（m01179）：窗口状态调试记录——默认关闭；开启后仅在状态变化时写一行，节流 ≥1 秒。
    /// 语义：只有"存在窗口状态"（真实 GUI 窗口、托盘已创建）时才记录；无窗口（离屏测试）不记录。
    fn debug_record_window_state(&mut self, ctx: &egui::Context, visible: bool) {
        if !self.window_state_debug {
            self.last_window_state = None;
            return;
        }
        if self.tray.is_none() {
            return;
        }
        let (minimized, focused) = ctx.input(|i| {
            let vp = i.viewport();
            (
                vp.minimized.unwrap_or(false),
                vp.focused.unwrap_or(false),
            )
        });
        let state = (visible, minimized, focused, self.hidden);
        if self.last_window_state == Some(state) {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if now.saturating_sub(self.last_window_log_ms) < 1000 {
            return;
        }
        self.last_window_state = Some(state);
        self.last_window_log_ms = now;
        zen_core::zlog_info!(
            "窗口状态: visible={visible} minimized={minimized} focused={focused} hidden_to_tray={}",
            self.hidden
        );
    }

    /// 设置页调试开关入口（运行时切换；重启后默认回到关闭，持久化需 zen-core 加配置字段）。
    pub fn set_window_state_debug(&mut self, on: bool) {
        self.window_state_debug = on;
        self.last_window_state = None;
        self.last_window_log_ms = 0;
    }

    /// 执行托盘动作。启停走与界面按钮相同的异步通道，不阻塞 UI。
    fn handle_tray_action(&mut self, ctx: &egui::Context, action: TrayAction) {
        match action {
            TrayAction::Show => self.show_window(ctx),
            TrayAction::Hide => self.hide_to_tray(ctx),
            TrayAction::StartProxy => {
                if self.backend.stats().is_running() {
                    self.message = Some(Message::ok(t(
                        self.view.lang,
                        "代理已在运行",
                        "The proxy is already running",
                    )));
                } else {
                    self.spawn_start(ctx);
                }
                self.dirty = true;
                ctx.request_repaint();
            }
            TrayAction::StopProxy => {
                if self.backend.stats().is_running() {
            self.spawn_stop(ctx, "tray");
                } else {
                    self.message = Some(Message::ok(t(
                        self.view.lang,
                        "代理当前未运行",
                        "The proxy is not running",
                    )));
                }
                self.dirty = true;
                ctx.request_repaint();
            }
            TrayAction::Quit => {
                zen_core::zlog_info!("收到退出指令");
                self.begin_quit(ctx);
            }
        }
    }

    /// 把窗口藏进托盘：只藏窗口，进程与代理继续运行。
    fn hide_to_tray(&mut self, ctx: &egui::Context) {
        // 隐藏优先于任何尚未完成的“显示”兜底：取消 pending，避免下一帧又把窗口拉回来。
        self.pending_show = None;
        // 两个命令缺一不可（依据：eframe-0.38.0/src/native/glow_integration.rs:687-701）：
        // - Visible(false)：原生窗口真正藏起来；
        // - Minimized(true)：让 eframe 的 ViewportInfo::visible() 判"不可见"，
        //   从而走 logic-only 低开销路径（只藏不最小化仍会全速重绘）。
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        if !self.hidden {
            self.hidden = true;
            zen_core::zlog_info!("窗口已隐藏，代理继续运行");
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    /// 从托盘/唤醒事件唤回窗口（v0.4.1 修复：不再只依赖同帧 `Focus`）。
    ///
    /// 本函数只做三件事：①记下显示前的原生状态用于日志/自测；②按原语义发
    /// `Visible(true) → Minimized(false) → Focus` 并清 `hidden`；③登记 `pending_show`，
    /// 由 `poll_pending_show` 在**后续逻辑帧**里（eframe 已应用上面的命令之后）重发 Focus
    /// 并用 Win32 原生 API 兜底恢复/置前，同时保证最终不带 `WS_EX_TOPMOST`。
    fn show_window(&mut self, ctx: &egui::Context) {
        let hwnd = self.window_hwnd;
        let pre = hwnd.map(tray_show::probe);
        let pre_text = pre
            .map(|s| s.summary())
            .unwrap_or_else(|| "none".to_string());
        zen_core::zlog_info!(
            "托盘显示：请求显示窗口（hidden_before={} window_hwnd={:?} viewport_visible={:?} viewport_minimized={:?} native=[{}] winit_cache={:?}）",
            self.hidden,
            hwnd,
            ctx.input(|i| i.viewport().visible()),
            ctx.input(|i| i.viewport().minimized),
            pre_text,
            self.last_winit_state
        );
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        self.hidden = false;
        self.dirty = true;
        // 后续帧兜底。不在此处直接调 ShowWindow：ViewportCommand 要等 logic 返回后由
        // eframe/egui-winit 应用（glow_integration.rs:742-746 / handle_viewport_output），
        // 同帧先动原生窗口会打乱 winit 的窗口状态缓存。next_at=now 表示“下一逻辑帧就试”。
        let now = Instant::now();
        self.pending_show = Some(PendingShow {
            hwnd,
            started: now,
            next_at: now,
            attempts: 0,
            confirmations: 0,
            last: pre,
            actions: tray_show::NativeActions::default(),
        });
        ctx.request_repaint();
        ctx.request_repaint_after(tray_show::SHOW_RETRY_INTERVAL);
    }

    /// 托盘/唤醒「显示窗口」的后续帧兜底（延迟 Focus + Win32 原生恢复/置前）。
    ///
    /// 时序（每帧由 `tick` 在唤醒/托盘处理之前调用一次）：
    /// - 第 1 次调用：`show_window` 刚排的 `ViewportCommand` 已由 eframe 应用；探一次原生状态
    ///   （日志 `before=` 即“仅靠 eframe/winit 基线命令”的结果），不达标才动 Win32；
    /// - 达标后隔 120ms 再复核一帧（`confirmations≥2`）才收尾并清 `pending_show`；
    /// - 失败（前台锁极强/窗口被禁用）最多 `SHOW_MAX_ATTEMPTS` 次或 `SHOW_DEADLINE` 后停止，
    ///   写 WARN 日志 + 闪任务栏按钮，不忙等、不 panic，且 `ensure_shown_and_foreground`
    ///   已确保不残留 TOPMOST。
    fn poll_pending_show(&mut self, ctx: &egui::Context) {
        let Some(mut p) = self.pending_show.take() else {
            return;
        };
        if self.hidden || self.quitting {
            zen_core::zlog_info!("托盘显示：窗口已再次隐藏/进入退出，取消后续置前重试");
            return;
        }
        let now = Instant::now();
        let mut next_delay = tray_show::SHOW_RETRY_INTERVAL;
        let mut finished = false;
        match p.hwnd {
            Some(hwnd) => {
                if !tray_show::window_alive(hwnd) {
                    zen_core::zlog_warn!(
                        "托盘显示：窗口句柄已失效（尝试前窗口已销毁），停止原生兜底"
                    );
                    return;
                }
                if now < p.next_at {
                    ctx.request_repaint_after(p.next_at.saturating_duration_since(now));
                    self.pending_show = Some(p);
                    return;
                }
                let before = tray_show::probe(hwnd);
                let (after, actions) =
                    tray_show::ensure_shown_and_foreground(hwnd, p.attempts + 1);
                p.attempts += 1;
                p.last = Some(after);
                p.actions = actions;
                zen_core::zlog_info!(
                    "托盘显示：原生恢复/置前尝试 attempt={} before=[{}] after=[{}] actions=[{}] winit_cache={:?}",
                    p.attempts,
                    before.summary(),
                    after.summary(),
                    actions.summary(),
                    self.last_winit_state
                );
                if after.settled() {
                    p.confirmations += 1;
                    if p.confirmations >= 2 {
                        zen_core::zlog_info!(
                            "托盘显示：窗口已恢复并带到前台（attempts={}，复核 {} 帧，{}）",
                            p.attempts,
                            p.confirmations,
                            after.summary()
                        );
                        finished = true;
                    } else {
                        next_delay = tray_show::SHOW_CONFIRM_INTERVAL;
                    }
                } else if p.attempts >= tray_show::SHOW_MAX_ATTEMPTS
                    || now.duration_since(p.started) >= tray_show::SHOW_DEADLINE
                {
                    zen_core::zlog_warn!(
                        "托盘显示：未能在 {} 次尝试 / {}ms 内把窗口带到前台（{}）；停止重试并已确保不保留 TOPMOST，请点任务栏按钮或托盘图标再试",
                        p.attempts,
                        now.duration_since(p.started).as_millis(),
                        after.summary()
                    );
                    tray_show::flash_taskbar(hwnd);
                    finished = true;
                } else if p.attempts <= 2 {
                    // winit 的 has_focus 缓存由 WM_ACTIVATE/WM_SETFOCUS 异步更新；隔帧再发 Focus。
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
            }
            None => {
                // 离屏测试 / 窗口尚未创建：不调 Win32，按逻辑帧补 Focus（不等 16ms 定时）。
                p.attempts += 1;
                if p.attempts >= 2 {
                    zen_core::zlog_info!(
                        "托盘显示：未取得主窗口 HWND（离屏测试或窗口尚未就绪），跳过原生兜底（已发 {} 次延迟 Focus）",
                        p.attempts
                    );
                    finished = true;
                } else {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
            }
        }
        if !finished {
            p.next_at = now + next_delay;
            ctx.request_repaint_after(next_delay);
            self.pending_show = Some(p);
        }
    }

    /// 自测钩子：把 `TrayAction::Show` 放进**与托盘左键/菜单相同的 pending 队列**，
    /// 并像托盘线程（`tray.rs:131-134`）那样 `request_repaint()` 唤醒界面。
    fn inject_tray_show_for_selftest(&mut self, ctx: &egui::Context) -> bool {
        let injected = self
            .tray
            .as_ref()
            .map(|tray| tray.inject_for_selftest(TrayAction::Show))
            .unwrap_or(false);
        if injected {
            ctx.request_repaint();
        }
        injected
    }

    /// `ZEN_DEBUG_TRAY_SELFTEST=1` 自测状态机（仅 `--debug-instance`）。
    ///
    /// 两个场景都走真实路径、不合成鼠标、不碰其它进程窗口：
    /// 1) **最小化→显示**：`ShowWindow(SW_MINIMIZE)` 原生最小化本进程测试窗口（等价用户点最小化），
    ///    再把 `TrayAction::Show` 放进托盘事件队列 → `Tray::poll → handle_tray_action → show_window`；
    /// 2) **隐藏到托盘→显示**：`hide_to_tray`（与 X 关窗/菜单“隐藏窗口”同一函数）→ 同样注入 Show。
    /// 每阶段用 Win32 原生观测（`tray_show::probe`）并把 `ZEN_TRAY_SELFTEST ...` 行写入日志；
    /// 最终输出 `ZEN_TRAY_SELFTEST result=PASS|FAIL ...` 并 `log::flush()`。
    fn tray_selftest_step(&mut self, ctx: &egui::Context) {
        let Some(mut st) = self.tray_selftest.take() else {
            return;
        };
        if st.phase == SelftestPhase::Done {
            return;
        }
        // 自测期间保持 ~50ms 的 tick 节拍（隐藏时默认心跳 1s 太慢）；Done 后自动停。
        ctx.request_repaint_after(Duration::from_millis(50));
        let now = Instant::now();
        if now < st.next_at {
            self.tray_selftest = Some(st);
            return;
        }
        let hwnd = self.window_hwnd;
        let probe = |h: Option<isize>| -> tray_show::ShowState {
            h.map(tray_show::probe).unwrap_or_default()
        };
        match st.phase {
            SelftestPhase::WaitReady => match hwnd {
                Some(h) => {
                    let s = tray_show::probe(h);
                    zen_core::zlog_info!(
                        "ZEN_TRAY_SELFTEST stage=ready hwnd={h} hidden={} {} winit_cache={:?} fg_pid={}",
                        self.hidden,
                        s.summary(),
                        self.last_winit_state,
                        s.foreground_pid
                    );
                    tray_show::minimize_for_selftest(h);
                    st.phase = SelftestPhase::MinimizeObserved;
                    st.next_at = now + Duration::from_millis(700);
                }
                None => {
                    zen_core::zlog_warn!(
                        "ZEN_TRAY_SELFTEST result=FAIL reason=no_hwnd（窗口未就绪或非 GUI 模式）"
                    );
                    zen_core::log::flush();
                    st.phase = SelftestPhase::Done;
                }
            },
            SelftestPhase::MinimizeObserved => {
                let s = probe(hwnd);
                st.minimize_before = Some(s);
                zen_core::zlog_info!(
                    "ZEN_TRAY_SELFTEST stage=minimized {} hidden={}",
                    s.summary(),
                    self.hidden
                );
                if s.iconic && !s.foreground {
                    let injected = self.inject_tray_show_for_selftest(ctx);
                    zen_core::zlog_info!(
                        "ZEN_TRAY_SELFTEST action=inject_show after=minimize injected={injected}"
                    );
                } else {
                    st.note.push_str(&format!(
                        "minimize_state_unexpected(iconic={},foreground={}) ",
                        u8::from(s.iconic),
                        u8::from(s.foreground)
                    ));
                }
                st.phase = SelftestPhase::AfterMinimizeShown;
                st.next_at = now + Duration::from_millis(1500);
            }
            SelftestPhase::AfterMinimizeShown => {
                let s = probe(hwnd);
                st.minimize_after = Some(s);
                zen_core::zlog_info!(
                    "ZEN_TRAY_SELFTEST stage=show-after-minimize hidden={} {}",
                    self.hidden,
                    s.summary()
                );
                st.minimize_ok = s.settled()
                    && !self.hidden
                    && st
                        .minimize_before
                        .map(|b| b.iconic && !b.foreground)
                        .unwrap_or(false);
                if !st.minimize_ok {
                    st.note.push_str(&format!("minimize_scenario_failed(after=[{}]) ", s.summary()));
                }
                self.hide_to_tray(ctx);
                st.phase = SelftestPhase::HideObserved;
                st.next_at = now + Duration::from_millis(900);
            }
            SelftestPhase::HideObserved => {
                let s = probe(hwnd);
                st.hide_before = Some(s);
                zen_core::zlog_info!(
                    "ZEN_TRAY_SELFTEST stage=hidden-before-show hidden={} {}",
                    self.hidden,
                    s.summary()
                );
                if !s.visible && s.iconic && self.hidden {
                    let injected = self.inject_tray_show_for_selftest(ctx);
                    zen_core::zlog_info!(
                        "ZEN_TRAY_SELFTEST action=inject_show after=hide injected={injected}"
                    );
                } else {
                    st.note.push_str(&format!(
                        "hide_state_unexpected(hidden={},visible={},iconic={}) ",
                        u8::from(self.hidden),
                        u8::from(s.visible),
                        u8::from(s.iconic)
                    ));
                }
                st.phase = SelftestPhase::AfterHideShown;
                st.next_at = now + Duration::from_millis(1500);
            }
            SelftestPhase::AfterHideShown => {
                let s = probe(hwnd);
                st.hide_after = Some(s);
                zen_core::zlog_info!(
                    "ZEN_TRAY_SELFTEST stage=show-after-hide hidden={} {}",
                    self.hidden,
                    s.summary()
                );
                st.hide_ok = s.settled()
                    && !self.hidden
                    && st
                        .hide_before
                        .map(|b| !b.visible && b.iconic && !b.foreground)
                        .unwrap_or(false);
                if !st.hide_ok {
                    st.note.push_str(&format!("hide_scenario_failed(after=[{}]) ", s.summary()));
                }
                st.phase = SelftestPhase::FinalWait;
                st.next_at = now + Duration::from_millis(1500);
            }
            SelftestPhase::FinalWait => {
                let s = probe(hwnd);
                st.final_state = Some(s);
                zen_core::zlog_info!(
                    "ZEN_TRAY_SELFTEST stage=final hidden={} {}",
                    self.hidden,
                    s.summary()
                );
                st.final_ok = s.settled() && !self.hidden;
                let pass = st.minimize_ok && st.hide_ok && st.final_ok;
                let fmt_state = |o: Option<tray_show::ShowState>| {
                    o.map(|x| x.summary()).unwrap_or_else(|| "none".to_string())
                };
                if pass {
                    zen_core::zlog_info!(
                        "ZEN_TRAY_SELFTEST result=PASS minimize_before=[{}] minimize_after=[{}] hide_before=[{}] hide_after=[{}] final=[{}] hidden={}",
                        fmt_state(st.minimize_before),
                        fmt_state(st.minimize_after),
                        fmt_state(st.hide_before),
                        fmt_state(st.hide_after),
                        fmt_state(st.final_state),
                        self.hidden
                    );
                } else {
                    zen_core::zlog_warn!(
                        "ZEN_TRAY_SELFTEST result=FAIL minimize_ok={} hide_ok={} final_ok={} note=[{}] minimize_before=[{}] minimize_after=[{}] hide_before=[{}] hide_after=[{}] final=[{}] hidden={}",
                        st.minimize_ok,
                        st.hide_ok,
                        st.final_ok,
                        st.note,
                        fmt_state(st.minimize_before),
                        fmt_state(st.minimize_after),
                        fmt_state(st.hide_before),
                        fmt_state(st.hide_after),
                        fmt_state(st.final_state),
                        self.hidden
                    );
                }
                zen_core::log::flush();
                st.phase = SelftestPhase::Done;
            }
            SelftestPhase::Done => {}
        }
        if st.phase != SelftestPhase::Done {
            self.tray_selftest = Some(st);
        }
    }

    /// 导入配置后重启自身：先拉起一个延迟 1.5 秒的替换进程，再走正常退出（还原系统代理、撤托盘）。
    ///
    /// 延迟 1.5 秒的原因：单实例互斥——新进程若立刻启动会判定"已有实例"而只唤醒旧窗口；
    /// 等旧进程退出后再启动才干净。
    /// 参数口径对齐 Go `upstreamchain`/重启实现（官方 #799 / 1671b9f）：重启是用户发起的，
    /// 新实例总是开窗可见（**不**沿用 `--hidden`）；仅在重启请求时代理正在运行才传
    /// `--start`，让新实例恢复代理运行状态（Go `RunPendingRestart`：`if start { args =
    /// []string{"--start"} }`；`--hidden` deliberately not carried over）。
    fn spawn_restart(&mut self, ctx: &egui::Context) {
        // 代理是否在运行：与底栏启停按钮同一来源（`self.view.running()` ← `snap.running`）。
        let proxy_on = self.view.running();
        match std::env::current_exe() {
            Ok(path) => {
                // 防御: 旧实现把 `cmd /C "timeout … & start \"\" \"<exe>\""` 整串交给 cmd，
                // Rust 又对含引号的参数做了一层转义 ⇒ cmd 收到的是被拆坏的路径，
                // 用户实测弹「Windows 系统找不到 \\」。改成 argv 分离 + PowerShell 延时拉起，
                // 不再依赖 cmd 的引号规则。
                // | 依据: crates/zen-gui/src/open_url.rs:27-41（同一项目里已验证的 argv 分离写法）
                // | 移除: 主程序支持「等旧实例退出再接管」的单实例握手后
                let (program, args) = restart_command_line(&path, proxy_on);
                let mut command = std::process::Command::new(&program);
                command.args(&args);
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    command.creation_flags(CREATE_NO_WINDOW);
                }
                match command.spawn() {
                    Ok(_) => zen_core::zlog_info!(
                        "导入配置后重启：已在 1.5 秒后拉起新实例（{}，proxy_on={proxy_on}，参数口径对齐 Go 1671b9f：始终开窗可见，仅代理在跑时传 --start）",
                        path.display()
                    ),
                    Err(err) => {
                        zen_core::zlog_warn!("导入配置后重启失败（无法拉起新实例）：{err}")
                    }
                }
            }
            Err(err) => zen_core::zlog_warn!("导入配置后重启失败：取不到当前 exe 路径：{err}"),
        }
        self.begin_quit(ctx);
    }

    /// 完整退出：撤托盘 → 还原系统代理 → 停代理 → 关窗（进程以 0 返回）。
    ///
    /// 与 `main.rs::run_gui` 的收尾互补：那边兜底再停一次（幂等），这里负责
    /// **系统代理还原**（`App::stop` 不动系统代理，依据：crates/zen-net/src/app.rs:125）。
    fn begin_quit(&mut self, ctx: &egui::Context) {
        if self.quitting {
            return;
        }
        self.quitting = true;
        self.hidden = false;
        // 进入退出流程后不再需要“把窗口带到前台”的兜底（避免退出途中再抢前台）。
        self.pending_show = None;
        self.tray_selftest = None;

        // 先撤托盘：通知区图标立刻消失，退出过程中不留"僵尸图标"。
        self.tray = None;

        let backend = self.backend.clone();
        let restore_proxy = self.status.system_proxy;
        zen_core::zlog_info!("开始退出：restore_system_proxy={restore_proxy}");
        // 同步等清理完成再关窗：关窗后 run_gui 会走"窗口已关闭"收尾，顺序不能反。
        self.rt.block_on(async move {
            if restore_proxy {
                if let Err(err) = backend.set_system_proxy(false).await {
                    zen_core::zlog_warn!("退出时还原系统代理失败：{err}");
                }
            }
            if let Err(err) = backend.stop().await {
                zen_core::zlog_warn!("退出时停止代理失败：{err}");
            }
        });

        // 发 Close：下一次 pass 判定 close_requested 且没有 CancelClose ⇒ 正常关窗，
        // run_native 返回 Ok ⇒ main 返回 0（正常退出码 0）。
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        ctx.request_repaint();
    }
}

/// 启动检查开关：「自动」与「提示」两种策略都在启动时检查一次（自动=检查+下载校验暂存；
/// 提示=只报告不下载），「关闭」不检查。发行版禁用自更新（`no_self_update`）时同样不跑。
/// 配置值仍沿用三态枚举，不改默认值。
pub(crate) fn startup_update_check_enabled(policy: zen_core::config::UpdatePolicy) -> bool {
    use zen_core::config::UpdatePolicy as P;
    policy != P::Disabled && !zen_core::update::no_self_update()
}

/// 列表更新状态变化 → 需要弹出的 toast（`None`＝无变化/无需提示）。
///
/// 抽成纯函数：GUI 离屏测试用 MockBackend（不联网、无状态），造不出"更新完成"，
/// 但"状态迁移 → 提示"的映射必须可验证，不能只靠真实网络跑一遍。
fn list_update_toast(
    lang: Lang,
    prev: &Option<crate::backend::ListUpdateState>,
    cur: &Option<crate::backend::ListUpdateState>,
) -> Option<(ToastKind, String)> {
    use crate::backend::ListUpdateState;
    if prev == cur {
        return None;
    }
    match cur {
        Some(ListUpdateState::Updated { rules }) => Some((
            ToastKind::Success,
            crate::trf!(lang, "列表更新完成，已更新 {} 条规则", "List update complete: {} rules updated", rules),
        )),
        // 后台（启动/周期）失败不弹：缓存版照常生效，每次启动都报错是噪音。
        // `toast=false` 时状态页那一行仍会显示失败原因。
        Some(ListUpdateState::Failed { message, toast: false }) => {
            let _ = message;
            None
        }
        Some(ListUpdateState::Failed { message, toast: true }) => Some((
            ToastKind::Error,
            crate::trf!(lang, "列表更新失败（继续使用缓存版）：{}", "List update failed (cached rules kept): {}", message),
        )),
        // Updating / 回到空闲：不弹（进度由状态页一行展示，避免每次重载都刷 toast）。
        _ => None,
    }
}

fn push_msg(queue: &Arc<Mutex<VecDeque<UiMsg>>>, ctx: &egui::Context, msg: UiMsg) {
    queue.lock().push_back(msg);
    ctx.request_repaint();
}

/// 后台操作内部键（ASCII，便于日志/测试稳定匹配）→ 当前语言可读名。
fn op_label(lang: Lang, op: &'static str) -> &'static str {
    match op {
        "autostart" => t(lang, "设置开机自启", "Set autostart"),
        "install-ca" => t(lang, "安装证书", "Install certificate"),
        "uninstall-ca" => t(lang, "卸载证书", "Uninstall certificate"),
        "check-update" => t(lang, "检查更新", "Check for updates"),
        "startup-check-update" => t(lang, "启动检查更新", "Startup update check"),
        "system-proxy" => t(lang, "设置系统代理", "Set system proxy"),
        "start-proxy" => t(lang, "启动代理", "Start proxy"),
        "stop-proxy" => t(lang, "停止代理", "Stop proxy"),
        "reload-rules" => t(lang, "重载规则", "Reload rules"),
        // 防御: 未知内部键原样显示（非空 ASCII），不 panic、不留空串｜依据: 内部键全集见 app.rs run_ops/spawn_* 调用点｜移除: op 改为枚举后
        _ => op,
    }
}

impl eframe::App for GuiApp {
    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        // 每帧取本进程主窗口 HWND（`eframe::Frame: HasWindowHandle`，见 tray_show.rs 模块文档）；
        // 同时记录 winit 缓存状态供日志/自测对照。离屏测试不走这里，字段保持 None。
        self.window_hwnd = tray_show::hwnd_from_frame(frame);
        self.last_winit_state = frame.winit_window().map(|w| {
            (
                w.has_focus(),
                w.is_visible().unwrap_or(false),
                w.is_minimized().unwrap_or(false),
            )
        });
        self.tick(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

/// 离屏测试用视图（真实 ConfigStore，不触网）。
#[cfg(test)]
pub(crate) fn test_view() -> AppView {
    let dir = zen_core::test_support::unique_dir("gui-view");
    let config = zen_core::config::ConfigStore::load_from(&dir).expect("load config");
    let snapshot = config.snapshot();
    let lang = Lang::from_locale(&snapshot.locale);
    AppView {
        snap: zen_core::stats::StatsSnapshot::default(),
        port: None,
        backend_kind: "mock",
        lang,
        config: snapshot,
        log_lines: Vec::new(),
        requests: Vec::new(),
        fonts_ok: true,
        list_update: None,
        sync: None,
    }
}

/// 「导入配置后重启」用的命令行：argv 分离，不再让 cmd 处理引号。
///
/// 结构＝`powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Milliseconds 1500;
/// Start-Process -FilePath '<exe>' [-ArgumentList '--start']"`。需要"先等旧实例退出再拉起"（单实例互斥），
/// 而旧写法把整串交给 `cmd /C`，Rust 又对含引号的参数再转义一层 ⇒ cmd 收到被拆坏的路径，
/// 用户实测弹「Windows 系统找不到 \\」（2026-12-13）。
///
/// `proxy_on`（重启请求时代理是否在运行）对齐 Go 1671b9f / `RunPendingRestart`：
/// 仅当为 `true` 时追加 `--start`，让新实例恢复代理运行；`--hidden` 一律不传（重启是
/// 用户发起的，窗口必须可见）；其余旧 argv 一概不沿用。
fn restart_command_line(exe: &std::path::Path, proxy_on: bool) -> (String, Vec<String>) {
    let quoted = exe.to_string_lossy().replace('\'', "''");
    let start_arg = if proxy_on {
        " -ArgumentList '--start'"
    } else {
        ""
    };
    (
        "powershell".to_string(),
        vec![
            "-NoProfile".to_string(),
            "-WindowStyle".to_string(),
            "Hidden".to_string(),
            "-Command".to_string(),
            format!(
                "Start-Sleep -Milliseconds 1500; Start-Process -FilePath '{quoted}'{start_arg}"
            ),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MockBackend;

    fn test_input() -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(450.0, 670.0),
            )),
            ..Default::default()
        }
    }

    /// 跑一帧离屏 UI，并把纹理增量显式消费掉。
    ///
    /// 防御: epaint 的 `TexturesDelta` 在 `Drop` 时 debug_assert 必须为空；离屏测试没有渲染器
    /// 消费纹理，`clear()` 等价于“已处理”。
    /// | 依据: epaint-0.38.0/src/textures.rs:335-343
    /// | 移除: 测试改为接真实 glow 渲染器（会真正上传纹理）时
    fn run_frame(ctx: &egui::Context, app: &mut GuiApp) -> egui::FullOutput {
        let mut out = ctx.run_ui(test_input(), |ui| app.draw(ui));
        out.textures_delta.clear();
        out
    }

    fn app_with_backend() -> (
        GuiApp,
        Arc<MockBackend>,
        tokio::runtime::Runtime,
        egui::Context,
    ) {
        let dir = zen_core::test_support::unique_dir("gui-app");
        let config = Arc::new(zen_core::config::ConfigStore::load_from(&dir).expect("config"));
        let backend = Arc::new(MockBackend::new(config));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("runtime");
        let ctx = egui::Context::default();
        let app = GuiApp::from_parts(
            &ctx,
            backend.clone(),
            runtime.handle().clone(),
            false,
            true,
        );
        (app, backend, runtime, ctx)
    }

    fn run_logic_frame(ctx: &egui::Context, app: &mut GuiApp) -> egui::LogicOutput {
        ctx.run_logic(&egui::RawInput::default(), |ctx| app.tick(ctx))
    }

    fn root_commands(out: &egui::LogicOutput) -> Vec<egui::ViewportCommand> {
        out.viewport_commands
            .get(&egui::ViewportId::ROOT)
            .cloned()
            .unwrap_or_default()
    }

    #[test]
    fn all_four_tabs_render_offscreen_without_panic() {
        let (mut app, backend, _runtime, ctx) = app_with_backend();
        for tab in Tab::ALL {
            app.tab = tab;
            let output = run_frame(&ctx, &mut app);
            // 每页都应产出至少一个图元（文字），不是空窗口
            assert!(!output.shapes.is_empty(), "{tab:?} 页面没有任何绘制内容");
        }
        assert!(!backend.stats().is_running(), "未点启动时不得自行启动代理");
    }

    #[test]
    fn show_window_emits_restore_commands_then_defers_focus_retry() {
        let (mut app, _backend, _runtime, ctx) = app_with_backend();
        // 第 1 帧：无待处理请求。
        let _ = run_logic_frame(&ctx, &mut app);
        assert!(app.pending_show.is_none());
        // 第 2 帧：触发 show_window（托盘左键/菜单“显示窗口”/WakeWatch 最终都走它）。
        let out1 = ctx.run_logic(&egui::RawInput::default(), |ctx| app.show_window(ctx));
        let cmds = root_commands(&out1);
        assert!(
            cmds.contains(&egui::ViewportCommand::Visible(true)),
            "应发 Visible(true): {cmds:?}"
        );
        assert!(
            cmds.contains(&egui::ViewportCommand::Minimized(false)),
            "应发 Minimized(false): {cmds:?}"
        );
        assert!(
            cmds.iter().any(|c| matches!(c, egui::ViewportCommand::Focus)),
            "应发 Focus: {cmds:?}"
        );
        assert!(!app.hidden, "show_window 应清除 hidden");
        let p = app.pending_show.as_ref().expect("应登记后续帧兜底");
        assert_eq!(
            p.attempts, 0,
            "同帧不得消费 pending（原生兜底必须等 eframe 应用命令后的下一逻辑帧）"
        );
        assert!(p.hwnd.is_none(), "离屏/无窗口时 hwnd=None，不调 Win32");
        // 第 3 帧：无 HWND → 延迟重发 1 次 Focus；第 4 帧收尾清 pending（不无限重试）。
        let out2 = run_logic_frame(&ctx, &mut app);
        assert!(
            root_commands(&out2)
                .iter()
                .any(|c| matches!(c, egui::ViewportCommand::Focus)),
            "下一逻辑帧应延迟重发 Focus"
        );
        let p2 = app.pending_show.as_ref().expect("首帧延迟 Focus 后 pending 仍在");
        assert_eq!(p2.attempts, 1);
        let out3 = run_logic_frame(&ctx, &mut app);
        assert!(app.pending_show.is_none(), "无 HWND 时 2 帧后应清理 pending");
        assert!(
            !root_commands(&out3)
                .iter()
                .any(|c| matches!(c, egui::ViewportCommand::Focus)),
            "pending 清理后不应再发 Focus"
        );
    }

    #[test]
    fn show_window_then_hide_cancels_pending_retry_and_keeps_hidden() {
        let (mut app, _backend, _runtime, ctx) = app_with_backend();
        let _ = run_logic_frame(&ctx, &mut app);
        let _ = ctx.run_logic(&egui::RawInput::default(), |ctx| app.show_window(ctx));
        assert!(app.pending_show.is_some());
        // 下一帧改为隐藏（与 X 关窗/菜单“隐藏窗口”同一路径）：隐藏优先，pending 取消。
        let out = ctx.run_logic(&egui::RawInput::default(), |ctx| {
            app.hide_to_tray(ctx);
            app.tick(ctx);
        });
        let cmds = root_commands(&out);
        assert!(cmds.contains(&egui::ViewportCommand::Visible(false)));
        assert!(cmds.contains(&egui::ViewportCommand::Minimized(true)));
        assert!(app.hidden, "hide_to_tray 应置 hidden");
        assert!(app.pending_show.is_none(), "隐藏后必须取消未完成的显示兜底");
        // 再跑一帧：不得冒出 Focus/Visible(true) 把窗口拉回来。
        let out2 = run_logic_frame(&ctx, &mut app);
        let cmds2 = root_commands(&out2);
        assert!(
            !cmds2.iter().any(|c| matches!(c, egui::ViewportCommand::Focus)),
            "隐藏后不得再发 Focus: {cmds2:?}"
        );
        assert!(
            !cmds2.contains(&egui::ViewportCommand::Visible(true)),
            "隐藏后不得再发 Visible(true): {cmds2:?}"
        );
        assert!(app.hidden);
    }

    #[test]
    fn tray_selftest_and_pending_are_absent_by_default() {
        let (app, _backend, _runtime, _ctx) = app_with_backend();
        assert!(app.tray_selftest.is_none(), "离屏/普通构造不得启用自测状态机");
        assert!(!app.debug_instance);
        assert!(app.pending_show.is_none());
        assert!(app.window_hwnd.is_none());
    }

    /// 验收脚本 `scripts\theme_shots.ps1` / `tab_funcs.ps1` 已改为**自动定位页签**
    /// （2026-12-09：扫页签栏一行像素 → 按间隙聚类 → 取每簇中心点击；簇数必须 = 页签数），
    /// 所以页签几何的硬约束从"固定坐标落在页签内"变成：
    /// ① 4 个**等宽**槽（等宽 ⇒ 相邻槽中心间距恒定，脚本按簇中心点击必落在本页签）；
    /// ② 每槽容纳 `icon(11)+gap(3)+文字(14px/字)` 且两侧留白 ≥8px（否则图标与文字会被
    ///    脚本的间隙聚类切成两簇）；
    /// ③ 总宽 + 间距 ≤ 450px 客户区（脚本把窗口固定成 450×670）。
    /// 真实像素由 tab_funcs/theme_shots 验收，这里只守公式（离屏默认字体无 CJK）。
    #[test]
    fn four_equal_tab_slots_fit_the_450px_client_width() {
        const CLIENT_W: f32 = 450.0;
        const PANEL_PADDING: f32 = 8.0 * 2.0; // egui Panel 默认左右内边距
        const SPACING: f32 = 8.0; // egui 默认 item_spacing.x
        let count = Tab::ALL.len() as f32;
        assert_eq!(count, 4.0, "原版 IA 是 4 个页签（主页/过滤列表/规则/设置）");
        let width = (CLIENT_W - PANEL_PADDING - SPACING * (count - 1.0)) / count;
        assert!(
            width >= 95.0,
            "槽宽 {width} < 95px：图标+文字放不下"
        );
        for tab in Tab::ALL {
            let chars = tab.label(Lang::ZhCn).chars().count() as f32;
            let content = 11.0 + 3.0 + 14.0 * chars;
            assert!(
                content <= width - 16.0,
                "{tab:?} 内容 {content}px 在槽宽 {width}px 下两侧留白不足 8px"
            );
            // 英文标签（Home/Filters/Rules/Settings）按 14px 字号下 ASCII 均宽 7.5px 估算。
            let en = tab.label(Lang::EnUs);
            let en_w = 7.5 * en.chars().count() as f32;
            assert!(
                en_w <= width - 16.0,
                "{tab:?} 英文标签 {en:?} 宽 {en_w}px 超出槽宽 {width}px"
            );
        }
        // 相邻槽中心间距 = width + spacing：远大于自动定位脚本的聚类间隙阈值（默认 12px），
        // 保证 4 个页签被识别为 4 个独立簇。
        assert!(width * count + SPACING * (count - 1.0) <= CLIENT_W - PANEL_PADDING);
    }

    #[test]
    fn start_action_reaches_backend_through_runtime() {
        let (mut app, backend, _runtime, ctx) = app_with_backend();
        app.run_ops(vec![Action::Start], &ctx);

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !backend.stats().is_running() {
            run_frame(&ctx, &mut app);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(backend.stats().is_running(), "启动任务未在 5 秒内到达后端");
        // 再驱动几帧让消息被消费
        for _ in 0..5 {
            run_frame(&ctx, &mut app);
            std::thread::sleep(Duration::from_millis(10));
        }
        let text = app.toast_texts().join("｜");
        assert!(text.contains("已启动"), "未显示启动结果：{text}");

        app.run_ops(vec![Action::Stop], &ctx);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && backend.stats().is_running() {
            run_frame(&ctx, &mut app);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!backend.stats().is_running(), "停止任务未生效");
    }

    // 只在 Mock 构建下成立：真实后端会真的写系统注册表，测试绝不能跑这条路径。
    #[test]
    #[cfg(not(feature = "real-backend"))]
    fn unimplemented_system_ops_surface_errors_in_ui() {
        let (mut app, _backend, _runtime, ctx) = app_with_backend();
        app.run_ops(vec![Action::SetAutostart(true)], &ctx);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_error = false;
        while Instant::now() < deadline && !saw_error {
            run_frame(&ctx, &mut app);
            if let Some(text) = app.message_text() {
                if text.contains("设置开机自启失败") && text.contains("未实现") {
                    saw_error = true;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(saw_error, "开机自启未实现时必须显示错误提示，实际：{:?}", app.message_text());
    }

    #[test]
    fn startup_update_check_follows_policy_and_manual_never_checks() {
        use zen_core::config::UpdatePolicy as P;
        // 自动/提示 = 启动检查；关闭 = 手动（不随启动）。
        assert!(startup_update_check_enabled(P::Automatic));
        assert!(startup_update_check_enabled(P::Prompt));
        assert!(!startup_update_check_enabled(P::Disabled));
    }

    #[test]
    fn language_switch_is_persisted_and_applied() {
        let (mut app, backend, _runtime, ctx) = app_with_backend();
        app.run_ops(vec![Action::SetLang(Lang::EnUs)], &ctx);
        assert_eq!(backend.config().locale(), "en-US");
        app.dirty = true;
        run_frame(&ctx, &mut app);
        assert_eq!(app.view.lang, Lang::EnUs);
        assert_eq!(Tab::Home.label(app.view.lang), "Home");
        assert_eq!(Tab::ALL.len(), 4);
    }

    #[test]
    fn language_switch_to_new_locales_is_persisted_and_applied() {
        for lang in Lang::all() {
            let (mut app, backend, _runtime, ctx) = app_with_backend();
            app.run_ops(vec![Action::SetLang(lang)], &ctx);
            assert_eq!(backend.config().locale(), lang.locale());
            app.dirty = true;
            run_frame(&ctx, &mut app);
            assert_eq!(app.view.lang, lang);
            assert_eq!(
                Tab::Settings.label(app.view.lang),
                crate::i18n::tr_key(lang, "app.tabs.settings").unwrap()
            );
            if lang != Lang::ZhCn {
                assert_ne!(Tab::Settings.label(lang), "设置", "{lang:?} 页签应已本地化");
            }
            assert_eq!(Lang::from_locale(&backend.config().locale()), lang);
            // 状态栏提示随目标语言（官方 settings.language.label + 语言自称）
            let label = crate::i18n::tr_key(lang, "settings.language.label").unwrap();
            let expected_message = format!("{label}: {}", lang.display_name());
            assert_eq!(app.message_text(), Some(expected_message.as_str()));
        }
    }

    #[test]
    fn list_update_toast_only_on_transition() {
        use crate::backend::ListUpdateState;
        let none: Option<ListUpdateState> = None;
        let updating = Some(ListUpdateState::Updating);
        let updated = Some(ListUpdateState::Updated { rules: 7 });
        let failed = Some(ListUpdateState::Failed {
            message: "超时".to_string(),
            toast: true,
        });
        // 后台（启动/周期）失败：状态页显示，但不弹一次性提示（2026-12-13 用户口径）。
        let failed_bg = Some(ListUpdateState::Failed {
            message: "超时".to_string(),
            toast: false,
        });
        assert_eq!(list_update_toast(Lang::ZhCn, &none, &updating), None, "开始更新不弹 toast");
        let (kind, text) = list_update_toast(Lang::ZhCn, &updating, &updated).expect("完成必须提示");
        assert_eq!(kind, ToastKind::Success);
        assert!(text.contains("7 条"), "{text}");
        let (kind, text) = list_update_toast(Lang::ZhCn, &updating, &failed).expect("失败必须提示");
        assert_eq!(kind, ToastKind::Error);
        assert!(text.contains("超时"), "{text}");
        assert_eq!(
            list_update_toast(Lang::ZhCn, &None, &failed_bg),
            None,
            "后台失败不得弹 toast（只进状态页）"
        );
        assert_eq!(list_update_toast(Lang::ZhCn, &updated, &updated), None, "同一状态不重复弹");
        // 非中文语种：英文提示（zh-TW 回退简体中文）
        let (_, en_text) = list_update_toast(Lang::EnUs, &updating, &updated).expect("完成必须提示");
        assert_eq!(en_text, "List update complete: 7 rules updated");
        // 失败原因文本来自后端（此处用英文输入，验证模板本身不含中文；中文原因属数据不属界面模板）
        let failed_en = Some(ListUpdateState::Failed {
            message: "timeout".to_string(),
            toast: true,
        });
        let (_, de_text) = list_update_toast(Lang::DeDe, &updating, &failed_en).expect("失败必须提示");
        assert!(de_text.contains("List update failed") && de_text.contains("timeout"), "{de_text}");
        assert!(!de_text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)), "{de_text}");
        let (_, tw_text) = list_update_toast(Lang::ZhTw, &updating, &updated).expect("完成必须提示");
        assert!(tw_text.contains("列表更新完成"), "{tw_text}");
    }

    #[test]
    fn restart_command_line_uses_powershell_and_keeps_path_intact() {
        let p = std::path::Path::new(r"E:\zen-target\release\zen-plus-rs.exe");
        let (program, args) = super::restart_command_line(p, false);
        assert_eq!(program, "powershell");
        assert_eq!(args[0], "-NoProfile");
        assert!(args[4].contains(r"E:\zen-target\release\zen-plus-rs.exe"), "{}", args[4]);
        assert!(!args[4].contains(r"\\\\"), "不得出现 cmd 式转义双反斜杠：{}", args[4]);
        assert!(
            !args[4].contains("--start"),
            "重启时代理未运行 ⇒ 不传 --start（对齐 Go RunPendingRestart）: {}",
            args[4]
        );
        assert!(
            !args[4].contains("--hidden"),
            "重启是用户发起的 ⇒ 不沿用 --hidden，窗口始终可见（Go 1671b9f）: {}",
            args[4]
        );
        // 带空格路径：PowerShell 单引号包住即可，不得再叠一层转义
        let p2 = std::path::Path::new(r"C:\Program Files\Zen\Zen.exe");
        let (_, args2) = super::restart_command_line(p2, false);
        assert!(args2[4].contains(r"'C:\Program Files\Zen\Zen.exe'"), "{}", args2[4]);
        // 重启时代理在运行 ⇒ 追加 `-ArgumentList '--start'`，新实例开窗后自动恢复代理。
        let (_, args3) = super::restart_command_line(p2, true);
        assert!(
            args3[4].contains(r"Start-Process -FilePath 'C:\Program Files\Zen\Zen.exe' -ArgumentList '--start'"),
            "{}",
            args3[4]
        );
    }

    /// 2026-12-16 dup-ops L2a：运行日志只在主页二级入口「日志页」可见时才取
    /// （旧实现每 400ms 无条件 `log::recent(500)` + clone 进 `AppView`）。
    #[test]
    fn dup_ops_log_lines_only_loaded_when_logs_visible() {
        let (mut app, _backend, _runtime, ctx) = app_with_backend();
        assert!(!app.status.show_logs, "初始应为主页（日志二级入口关闭）");
        assert!(app.view.log_lines.is_empty(), "关闭日志入口时不应持有运行日志副本");

        // 1) 关闭状态 + 周期到期：刷新后仍不取日志。
        let token = format!("dup-ops-l2a-{}", std::process::id());
        zen_core::log::write("INFO", &format!("{token}-hidden"));
        app.last_refresh = Instant::now() - Duration::from_millis(1000);
        run_frame(&ctx, &mut app);
        assert!(!app.status.show_logs, "周期刷新不应打开日志入口");
        assert!(
            app.view.log_lines.is_empty(),
            "日志入口关闭时刷新不应取日志，实际 {} 行",
            app.view.log_lines.len()
        );

        // 2) Ctrl+L 打开：同一帧内 refresh，最新日志立刻可见（不等下一次 400ms）。
        zen_core::log::write("WARN", &format!("{token}-opened"));
        let mut input = test_input();
        input.events.push(egui::Event::ModifiersChanged(egui::Modifiers::CTRL));
        input.events.push(egui::Event::Key {
            key: egui::Key::L,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::CTRL,
        });
        let mut out = ctx.run_ui(input, |ui| app.draw(ui));
        out.textures_delta.clear();
        assert!(app.status.show_logs, "Ctrl+L 应打开日志二级入口");
        assert!(
            app.view
                .log_lines
                .iter()
                .any(|line| line.contains(&format!("{token}-opened"))),
            "打开当帧应看到最新日志（实际 {} 行）",
            app.view.log_lines.len()
        );

        // 3) 再按 Ctrl+L 关闭：当帧 refresh 释放 log_lines。
        let mut input = test_input();
        input.events.push(egui::Event::ModifiersChanged(egui::Modifiers::CTRL));
        input.events.push(egui::Event::Key {
            key: egui::Key::L,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::CTRL,
        });
        let mut out = ctx.run_ui(input, |ui| app.draw(ui));
        out.textures_delta.clear();
        assert!(!app.status.show_logs, "再次 Ctrl+L 应关闭日志入口");
        assert!(
            app.view.log_lines.is_empty(),
            "关闭当帧应释放 log_lines（实际 {} 行）",
            app.view.log_lines.len()
        );
    }
}

/// 内嵌页头图标：assets/zen_header_64.png（64×64 32 位 RGBA PNG，新盾牌简化稿）。
const HEADER_ICON_PNG: &[u8] = include_bytes!("../assets/zen_header_64.png");

/// 解码内嵌页头图标 → (RGBA8 字节, 宽, 高)。
fn decode_header_icon() -> Result<(Vec<u8>, u32, u32), String> {
    let mut reader = png::Decoder::new(std::io::Cursor::new(HEADER_ICON_PNG))
        .read_info()
        .map_err(|err| format!("解码内嵌页头图标失败：{err}"))?;
    let size = reader
        .output_buffer_size()
        .ok_or_else(|| "内嵌页头图标尺寸非法".to_string())?;
    let mut buf = vec![0u8; size];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|err| format!("解码内嵌页头图标失败：{err}"))?;
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
        return Err(format!(
            "内嵌页头图标必须是 32 位 RGBA PNG（实际 {:?}/{:?}）",
            info.color_type, info.bit_depth
        ));
    }
    if (info.width, info.height) != (64, 64) {
        return Err(format!(
            "内嵌页头图标应为 64×64（实际 {}×{}）",
            info.width, info.height
        ));
    }
    buf.truncate(info.buffer_size());
    Ok((buf, info.width, info.height))
}

/// 载入页头图标纹理（固定 64px 简化稿，页面按 20×20 绘制）。
fn load_header_icon(ctx: &egui::Context) -> egui::TextureHandle {
    let (rgba, width, height) =
        decode_header_icon().expect("内嵌页头图标 assets/zen_header_64.png 应可解码");
    let image = egui::ColorImage::from_rgba_unmultiplied([width as usize, height as usize], &rgba);
    ctx.load_texture("zen-header-icon", image, egui::TextureOptions::LINEAR)
}

#[cfg(test)]
mod header_icon_tests {
    #[test]
    fn embedded_header_icon_is_64x64_rgba() {
        let (rgba, width, height) = super::decode_header_icon().expect("内嵌页头图标应可解码");
        assert_eq!((width, height), (64, 64), "页头图标尺寸应为 64x64");
        assert_eq!(rgba.len(), 64 * 64 * 4, "RGBA 字节数应为 宽*高*4");
        assert!(
            rgba.chunks_exact(4).any(|px| px[3] == 255),
            "页头图标不能全透明"
        );
    }
}
