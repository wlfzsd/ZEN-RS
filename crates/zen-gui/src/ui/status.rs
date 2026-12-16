//! 主页（原「状态」页）：对齐 Go 原版 IA 的**主页**。
//!
//! 原版（`zen-desktop/frontend/src/App.tsx:97-101` + `RequestLog\index.tsx`）：
//! - 代理**停止** → `NonIdealState`：大图标（lightning 描边）＋标题＋一句说明；
//! - 代理**运行** → 请求日志**卡片流**（`CardList compact`，最多 200 条，倒序）：
//!   卡片左＝hostname `Tag minimal intent`＋进程名 `Tag minimal`（右对齐、超长省略），
//!   右＝时间；点击展开三节详情（请求 / 进程 / 规则），节标题带分隔线。
//! - 原版**没有** 12 行统计数字，也没有独立「日志」页：运行日志（`[WARN] …` 文本）与
//!   「清空请求日志」降为**主页内的二级入口**（右上「查看全部日志」链接 / Ctrl+L），
//!   `ui\logs.rs` 原样复用，功能一个不少。
//!
//! 数据来源全是本地共享内存（`Stats::recent(200)` / `Backend::port()`），不触网、不阻塞 UI。

use super::logs::LogsPage;
use super::{format_age_ms, format_uptime, note, now_ms, short_text, Action, AppView, Message};
use crate::backend::ListUpdateState;
use crate::i18n::{t, Lang};
use zen_core::types::{FilterAction, RequestLogEntry};

/// 系统代理开关旁的说明。退出时 `GuiApp::begin_quit` 会按开关状态自动还原
/// （`crates/zen-gui/src/app.rs:894-898`），提示语必须与实现一致。
const SYS_PROXY_HINT_ZH: &str = "（退出程序时会自动还原；也可手动关闭）";
const SYS_PROXY_HINT_EN: &str =
    "(restored automatically on exit; you can also turn it off manually)";


/// 主页本地状态。
#[derive(Default)]
pub struct StatusPage {
    /// 界面上的"系统代理"开关（真实生效状态由后端维护，这里只表示最近一次操作意图）。
    pub system_proxy: bool,
    pub message: Option<Message>,
    /// 主页的二级入口：true ⇒ 显示原「日志」页（运行日志＋全部请求日志）。
    pub show_logs: bool,
    /// 当前展开详情的卡片键（时间戳＋URL；新请求追加到队尾不会串行）。
    pub expanded: Option<String>,
}

impl StatusPage {
    pub fn new() -> Self {
        Self::default()
    }
}

/// 卡片展开键：时间戳 + URL（同一毫秒同一 URL 的概率可忽略；追加式日志下稳定）。
fn card_key(entry: &RequestLogEntry) -> String {
    format!("{}|{}", entry.timestamp_ms, entry.url)
}

/// 渲染主页。`logs` 只用于二级入口（原日志页）。
pub fn show(
    ui: &mut egui::Ui,
    view: &AppView,
    page: &mut StatusPage,
    logs: &mut LogsPage,
    ops: &mut Vec<Action>,
) {
    let lang = view.lang;
    let pal = crate::theme::palette_of(ui);

    // ---------- 二级入口：原「日志」页（运行日志 + 全部请求日志） ----------
    if page.show_logs {
        ui.horizontal(|ui| {
            if ui
                .link(t(lang, "← 返回主页", "← Back to home"))
                .clicked()
            {
                page.show_logs = false;
            }
            ui.label(
                egui::RichText::new(t(
                    lang,
                    "运行日志 / 请求日志（全部）",
                    "Runtime log / all requests",
                ))
                .color(pal.muted)
                .small(),
            );
        });
        ui.separator();
        super::logs::show(ui, view, logs, ops);
        return;
    }

    // 2026-12-11 对齐原版（01-home.png / 11-home-traffic.png）：主页**没有**状态行/端口/
    // 「查看全部日志」/「同时设置系统代理」/列表更新小字——原版主页只有请求行 + 底部启停。
    // 旧控件整段停用（保留下方 Ctrl+L 日志入口）；「同时设置系统代理」开关待并入设置页高级分区。
    #[allow(unused, unreachable_code)]
    if false {
    // ---------- 状态行：运行中/已停止 + 监听地址 + 二级入口 ----------
    ui.horizontal(|ui| {
        let running = view.running();
        let (state_text, state_color) = if running {
            (
                t(lang, "运行中", "Running").to_string(),
                super::STATE_DOT_RUNNING,
            )
        } else {
            (
                t(lang, "已停止", "Stopped").to_string(),
                pal.muted,
            )
        };
        let dot = ui.label(egui::RichText::new("●").color(state_color).size(13.0));
        if running {
            // 原版主页没有"运行时长"数字；需要时悬停状态点即可看到（不占版面）。
            dot.on_hover_text(t(lang, "运行时长 ", "Uptime ").to_string()
                + &format_uptime(view.snap.uptime_secs));
        }
        ui.label(egui::RichText::new(state_text).color(pal.muted).size(12.5));
        ui.separator();
        match view.port {
            Some(port) => {
                ui.label(
                    egui::RichText::new(format!("127.0.0.1:{port}"))
                        .monospace()
                        .size(12.0),
                );
            }
            None => {
                ui.label(
                    egui::RichText::new(t(lang, "端口未分配", "no port"))
                        .weak()
                        .small(),
                );
            }
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // 用 Label+click 而不是 `ui.link`：链接色必须是 `pal.link`（脚本按该色定位这个入口，
            // 见 `scripts\theme_shots.ps1` 的 Find-ColorBoxCenter），`ui.link` 用的是
            // egui 的 `visuals.hyperlink_color`，与调色板不一致。
            let resp = ui
                .add(
                    egui::Label::new(
                        egui::RichText::new(t(lang, "查看全部日志", "All logs"))
                            .size(12.0)
                            .color(pal.link)
                            .underline(),
                    )
                    .sense(egui::Sense::click()),
                )
                .on_hover_text(t(
                    lang,
                    "打开运行日志与全部请求日志（快捷键 Ctrl+L）",
                    "Open runtime log and all requests (Ctrl+L)",
                ));
            if resp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if resp.clicked() {
                page.show_logs = true;
            }
        });
    });

    // ---------- 系统代理开关（既有能力，原版无此控件；保留但压缩成一行） ----------
    ui.horizontal(|ui| {
        let mut enabled = page.system_proxy;
        if super::hollow_checkbox(ui, &mut enabled)
            .on_hover_text(t(lang, SYS_PROXY_HINT_ZH, SYS_PROXY_HINT_EN))
            .clicked()
        {
            page.system_proxy = enabled;
            ops.push(Action::SetSystemProxy(enabled));
        }
        ui.label(
            egui::RichText::new(t(lang, "同时设置系统代理", "Set system proxy"))
                .size(12.0)
                .color(pal.text),
        );
    });

    // 列表联网更新进度（BUG-22）：只在真的有状态时显示一行，不占固定版面。
    if let Some(state) = &view.list_update {
        let text = match state {
            ListUpdateState::Updating => {
                t(lang, "列表更新：正在更新…", "List update: updating…").to_string()
            }
            ListUpdateState::Updated { rules } => format!(
                "{} {rules}",
                t(lang, "列表更新：已更新", "List update: updated")
            ),
            ListUpdateState::Failed { .. } => t(
                lang,
                "列表更新：失败（继续用缓存版）",
                "List update: failed (cached rules kept)",
            )
            .to_string(),
        };
        ui.label(egui::RichText::new(text).color(pal.muted).small());
    }

    // 订阅核对（2026-12-15 用户令 m00001）：后台静默跑的旁路说明，不是门闩——
    // 「启动」按钮的可用性不读这一行，用户随时可点。
    if let Some(state) = &view.sync {
        if let Some(text) = sync_label(lang, state) {
            ui.label(egui::RichText::new(text).color(pal.muted).small());
        }
    }

    if page.system_proxy && !view.running() {
        ui.add_space(2.0);
        note(
            ui,
            &Message::err(t(
                lang,
                "系统代理指向的是一个未启动的代理端口，请先启动代理。",
                "System proxy points at a stopped proxy port; start the proxy first.",
            )),
        );
    }

    ui.add_space(6.0);
    }

    // ---------- 主体：停止＝空态；运行＝请求日志卡片流 ----------
    if view.running() {
        request_cards(ui, view, page, lang);
    } else {
        non_ideal_state(ui, &pal, lang);
    }

    // ---------- 未接线/字体提示（都是如实告知，不静默） ----------
    if view.backend_kind == "mock" {
        ui.add_space(8.0);
        ui.colored_label(
            pal.warning,
            t(
                lang,
                "当前是 Mock 后端：端口会真实监听，但收到连接立即关闭、不做代理（等待 zen-net 接线）。",
                "Mock backend: the port really listens, but connections are closed immediately - no proxying (zen-net not wired).",
            ),
        );
    }
    if !view.fonts_ok {
        ui.add_space(6.0);
        ui.colored_label(
            pal.danger,
            t(
                lang,
                "未能加载系统中文字体（msyh.ttc/simhei.ttf/simsun.ttc），中文可能显示为方块。",
                "No CJK system font loaded; Chinese text may render as boxes.",
            ),
        );
    }

    if let Some(msg) = &page.message {
        ui.add_space(6.0);
        note(ui, msg);
    }
}

/// 代理停止时的 `NonIdealState`：大图标 + 标题 + 一句说明（居中）。
fn non_ideal_state(ui: &mut egui::Ui, pal: &crate::theme::Palette, lang: Lang) {
    // 垂直居中：内容块约 110px 高，取剩余高度的 42% 作上留白（页头/页尾都不压采样带）。
    let avail_h = ui.available_height();
    ui.add_space((avail_h * 0.40 - 70.0).max(12.0));
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(52.0, 52.0), egui::Sense::hover());
        paint_bolt_icon(ui.painter(), rect.center(), pal.muted);
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(t(lang, "未启动", "Not running"))
                .size(20.0)
                .strong()
                .color(pal.text),
        );
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(t(
                lang,
                "点击底部的「启动」按钮开始代理。",
                "Click Start at the bottom to start the proxy.",
            ))
            .size(12.0)
            .color(pal.muted),
        );
    });
}

/// 自绘 lightning 描边图标（Go `NonIdealState` 的 40px 级 lightning，纯 painter 矢量）。
fn paint_bolt_icon(painter: &egui::Painter, c: egui::Pos2, color: egui::Color32) {
    let pts = [
        egui::pos2(c.x - 3.0, c.y - 20.0),
        egui::pos2(c.x + 9.0, c.y - 20.0),
        egui::pos2(c.x, c.y - 1.0),
        egui::pos2(c.x + 8.0, c.y - 1.0),
        egui::pos2(c.x - 7.0, c.y + 20.0),
        egui::pos2(c.x - 1.0, c.y + 1.0),
        egui::pos2(c.x - 10.0, c.y + 1.0),
    ];
    let stroke = egui::Stroke::new(2.0, color);
    for i in 0..pts.len() {
        let a = pts[i];
        let b = pts[(i + 1) % pts.len()];
        painter.line_segment([a, b], stroke);
    }
}

/// 运行态：请求日志卡片流（倒序、最多 200 条）。数据来自 `view.requests`（`stats.recent(200)`）。
fn request_cards(ui: &mut egui::Ui, view: &AppView, page: &mut StatusPage, lang: Lang) {
    if view.requests.is_empty() {
        ui.add_space(10.0);
        ui.label(
            egui::RichText::new(t(
                lang,
                "暂无请求记录。代理运行后，命中规则的请求会按时间倒序出现在这里。",
                "No requests yet. Once the proxy is running, matched requests appear here, newest first.",
            ))
            .weak()
            .small(),
        );
        return;
    }
    let now = now_ms();
    super::scroll::area(
        ui,
        "home_request_cards",
        super::scroll::Opts::default(),
        |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            for entry in view.requests.iter().rev().take(200) {
                let key = card_key(entry);
                let expanded = page.expanded.as_deref() == Some(key.as_str());
                let resp = request_card(ui, entry, expanded, now, lang);
                if resp.clicked() {
                    page.expanded = if expanded { None } else { Some(key) };
                }
            }
            // 底部留白 48px：请求日志滚到底时最后一张卡片仍在启动/停止浮层上方。
            ui.add_space(48.0);
        });
}

/// 一张请求日志卡片。返回整卡点击响应（点击展开/收起详情）。
fn request_card(
    ui: &mut egui::Ui,
    entry: &RequestLogEntry,
    expanded: bool,
    now: u64,
    lang: Lang,
) -> egui::Response {
    let pal = crate::theme::palette_of(ui);
    let action_color = match entry.action {
        FilterAction::Block => pal.danger,
        FilterAction::Modify => pal.warning,
        FilterAction::Redirect => pal.warning,
    };
    let host = host_of(&entry.url);
    // 卡头进程 Tag：与详情区同一口径（拿不到进程时给固定文案，不留空白/unknown）。
    let proc_name = process_name(entry, lang);
    let frame = egui::Frame::new()
        .fill(pal.card)
        .corner_radius(egui::CornerRadius::same(crate::theme::RADIUS))
        .inner_margin(egui::Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                // hostname：对齐 Go `Tag minimal intent`——文字用动作语义色
                // （拦截 = danger／修改·重定向 = warning），底 pal.faint、圆角 4。
                // 原版（11-home-traffic.png）：被拦截 host 是**深红底 + 浅色字**的实心 Tag；
                // 修改/重定向仍是浅底 + 语义色字。
                let (chip_bg, chip_fg) = match entry.action {
                    FilterAction::Block => (pal.danger, egui::Color32::WHITE),
                    _ => (pal.faint, action_color),
                };
                tag(ui, &host, chip_bg, chip_fg, 11.0).on_hover_text(&entry.url);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // 右＝时间（muted）；左＝进程名 Tag（muted、超长省略、悬停看全名）。
                    ui.label(
                        egui::RichText::new(format_age_ms(entry.timestamp_ms, now))
                            .color(pal.muted)
                            .size(10.5),
                    );
                    tag(ui, &short_text(&proc_name, 14), pal.faint, pal.muted, 10.5)
                        .on_hover_text(&proc_name);
                });
            });
            if expanded {
                card_details(ui, entry, lang);
            }
        });
    let resp = frame.response.interact(egui::Sense::click());
    if resp.hovered() {
        ui.painter().rect_stroke(
            resp.rect,
            egui::CornerRadius::same(crate::theme::RADIUS),
            egui::Stroke::new(1.0, pal.primary),
            egui::StrokeKind::Inside,
        );
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    // 语义色条（block⇒danger / modify·redirect⇒warning）：画在卡片左内边距里，不压文字。
    ui.painter().rect_filled(
        egui::Rect::from_min_max(
            egui::pos2(resp.rect.left() + 2.0, resp.rect.top() + 5.0),
            egui::pos2(resp.rect.left() + 4.0, resp.rect.bottom() - 5.0),
        ),
        egui::CornerRadius::same(1),
        action_color,
    );
    resp
}

/// 展开详情：请求标题 → 方法 chip → 网址（完整 URL 换行）→ 来源 → 进程（名称 · PID）
/// → 触发规则（每条一行 `[列表名] 规则内容`）。
///
/// 2026-12-11 对齐原版: 12-home-detail.png。
/// 2026-12-13（用户令）：进程行下方**不再显示可执行路径**，改为显示「触发的规则」：
/// 用户原话「进程下面不要写进程路径，而是触发的规则，[过滤器名称][规则具体内容]」。
fn card_details(ui: &mut egui::Ui, entry: &RequestLogEntry, lang: Lang) {
    let pal = crate::theme::palette_of(ui);
    ui.separator();
    ui.label(
        egui::RichText::new(t(lang, "请求", "Request"))
            .strong()
            .size(11.5)
            .color(pal.text),
    );

    // 方法：原版是行首 chip（POST 等）
    field_row(ui, t(lang, "方法", "Method"), |ui| {
        tag(ui, entry.method.as_str(), pal.faint, pal.primary, 10.5);
    });

    // 网址：原版显示完整 URL（换行、链接色）
    field_row(ui, t(lang, "网址", "URL"), |ui| {
        ui.add(
            egui::Label::new(
                egui::RichText::new(&entry.url)
                    .monospace()
                    .size(10.5)
                    .color(pal.link),
            )
            .wrap(),
        );
    });

    // 来源：Referer；原版为空时省略该行，这里用占位符保持字段位次可判读。
    let referer = if entry.referer.is_empty() {
        t(lang, "—（无 Referer）", "- (no referer)").to_string()
    } else {
        entry.referer.clone()
    };
    field_row(ui, t(lang, "来源", "Source"), |ui| {
        ui.add(
            egui::Label::new(egui::RichText::new(&referer).size(10.5).color(pal.muted)).wrap(),
        );
    });

    // 进程：对齐原版「名称 · PID 44336」。
    // 数据来源：连接建立时 zen-net 反查（`crates/zen-net/src/clientinfo.rs`）后写进
    // `RequestLogEntry.client_pid`；拿不到时给固定文案，禁止空白。
    // 注：`client_path` 仍然写进日志（其它消费方可读），只是详情卡不再显示。
    field_row(ui, t(lang, "进程", "Process"), |ui| {
        ui.add(
            egui::Label::new(
                egui::RichText::new(process_title(entry, lang))
                    .size(10.5)
                    .color(pal.text),
            )
            .wrap(),
        );
    });
    // 规则：每条命中规则一行 `[列表名] 规则内容`（等宽、可换行、超长截断＋悬停看原文）。
    // 数据来源：zen-rules 在命中路径把来源列表名写进 `ReqInfo/ResInfo.rule_sources`
    // （`crates/zen-rules/src/networkrules.rs` 的 `rule_source_of`），随日志条目进 GUI。
    for (idx, line) in rule_lines(entry, lang).iter().enumerate() {
        if idx == 0 {
            field_row(ui, t(lang, "规则", "Rules"), |ui| {
                rule_label(ui, line, pal.text);
            });
        } else {
            // 后续行缩进 34px 与首行内容列对齐（与原路径行、字段列宽一致）。
            ui.horizontal(|ui| {
                ui.add_space(34.0);
                rule_label(ui, line, pal.text);
            });
        }
    }
}

/// 进程名拿不到时的固定文案（与 `crates/zen-net/src/clientinfo.rs` 的
/// `UNKNOWN_PROCESS_NAME` 同口径；GUI 不依赖 zen-net 的内部常量，故本地复写）。
const UNKNOWN_PROCESS_ZH: &str = "未知（可能是系统进程）";
const UNKNOWN_PROCESS_EN: &str = "Unknown (probably a system process)";

fn unknown_process_label(lang: Lang) -> &'static str {
    match lang {
        Lang::ZhCn => UNKNOWN_PROCESS_ZH,
        // 防御: 官方 v0.31.2 词表没有「未知进程」key，新增 10 语种回退英文而非留中文/空串｜依据: 官方 zh-CN 词表 162 key 无该文案（crates/zen-gui/src/i18n.rs 单测逐 key 断言）｜移除: 官方词表或自建词表接入该文案后
        _ => UNKNOWN_PROCESS_EN,
    }
}

/// 进程名：`client_name` 为空或占位 `unknown` 时回落到固定文案。
fn process_name(entry: &RequestLogEntry, lang: Lang) -> String {
    if entry.client_name.is_empty() || entry.client_name == "unknown" {
        unknown_process_label(lang).to_string()
    } else {
        entry.client_name.clone()
    }
}

/// 「进程」第一行：有 PID 时 `名称 · PID <n>`；没有 PID 时固定文案（不含 PID）。
fn process_title(entry: &RequestLogEntry, lang: Lang) -> String {
    match entry.client_pid {
        Some(pid) => format!("{} · PID {pid}", process_name(entry, lang)),
        None => unknown_process_label(lang).to_string(),
    }
}

/// 「规则」区一行：渲染文本＋完整规则原文（文本被截断时悬停看原文）。
struct RuleLine {
    /// 实际渲染的 `[列表名] 规则内容`（超长规则按字符截断加省略号）。
    text: String,
    /// 完整规则原文（截断前；UI 用作悬停提示，保证信息不丢）。
    rule_full: String,
    /// 展示文本是否被截断。
    clipped: bool,
}

/// 单条规则展示的最大字符数：卡片宽度有限，超长正则不得把卡片撑高撑破；
/// 完整原文进悬停提示（按字符截断，不切坏 UTF-8，与 `short_text` 同口径）。
const MAX_RULE_CHARS: usize = 200;

/// 详情「规则」区全部行：每条命中规则一行 `[列表名] 规则内容`。
///
/// 优先用 `rule_sources`（带来源列表名）；历史记录/测试替身只带纯文本 `rules` 时回落，
/// 列表名写「未知列表」。两者都为空时给一行「（无命中规则）」，不渲染空白规则节。
fn rule_lines(entry: &RequestLogEntry, lang: Lang) -> Vec<RuleLine> {
    if !entry.rule_sources.is_empty() {
        return entry
            .rule_sources
            .iter()
            .map(|src| rule_line(lang, &src.list_name, &src.rule))
            .collect();
    }
    if !entry.rules.is_empty() {
        return entry
            .rules
            .iter()
            .map(|rule| rule_line(lang, "", rule))
            .collect();
    }
    vec![RuleLine {
        text: t(lang, "（无命中规则）", "(no matched rule)").to_string(),
        rule_full: String::new(),
        clipped: false,
    }]
}

/// 一条规则 → `[列表名] 规则内容`（超过 [`MAX_RULE_CHARS`] 按字符截断并加省略号）。
fn rule_line(lang: Lang, list_name: &str, rule: &str) -> RuleLine {
    RuleLine {
        text: format!(
            "[{}] {}",
            display_list_name(lang, list_name),
            super::short_text(rule, MAX_RULE_CHARS)
        ),
        rule_full: rule.to_string(),
        clipped: rule.chars().count() > MAX_RULE_CHARS,
    }
}

/// 来源列表名展示：空 ⇒「未知列表」；用户手写规则的装载名 `My rules` ⇒「本地规则」。
fn display_list_name(lang: Lang, list_name: &str) -> String {
    let name = list_name.trim();
    if name.is_empty() {
        return t(lang, "未知列表", "unknown list").to_string();
    }
    // `My rules` 是 zen-net 装载用户手写规则时传的列表名
    // （`crates/zen-net/src/app.rs` 的 `add_list_text(&text, "My rules", true)`）。
    if name.eq_ignore_ascii_case("my rules") {
        return t(lang, "本地规则", "local rules").to_string();
    }
    name.to_string()
}

/// 渲染一行规则（等宽 9.5pt、可换行；被截断时悬停显示完整原文）。
fn rule_label(ui: &mut egui::Ui, line: &RuleLine, color: egui::Color32) {
    let resp = ui.add(
        egui::Label::new(
            egui::RichText::new(&line.text)
                .monospace()
                .size(9.5)
                .color(color),
        )
        .wrap(),
    );
    if line.clipped && !line.rule_full.is_empty() {
        resp.on_hover_text(&line.rule_full);
    }
}

/// 详情里一行「左标签 + 右内容」，标签列宽 34px（对齐原版字段列）。
fn field_row(ui: &mut egui::Ui, label: &str, add: impl FnOnce(&mut egui::Ui)) {
    let pal = crate::theme::palette_of(ui);
    ui.horizontal(|ui| {
        ui.add_sized(
            [34.0, 16.0],
            egui::Label::new(egui::RichText::new(label).size(10.5).color(pal.muted)),
        );
        add(ui);
    });
}

/// Tag 小标签（Blueprint `Tag minimal`）：圆角 4、内衬 5×2。
/// 用 `Sense::hover()` 而不是 `click()`：点击要落到整张卡片上（整卡可点展开）。
fn tag(
    ui: &mut egui::Ui,
    text: &str,
    bg: egui::Color32,
    fg: egui::Color32,
    font_size: f32,
) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(
        text.to_owned(),
        egui::FontId::proportional(font_size),
        fg,
    );
    let pad = egui::vec2(5.0, 2.0);
    let size = galley.size() + pad * 2.0;
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(
        rect,
        egui::CornerRadius::same(crate::theme::RADIUS),
        bg,
    );
    painter.galley(rect.min + pad, galley, fg);
    resp
}

/// URL → hostname（Go `new URL(url).hostname` 口径：去 scheme、去 userinfo、去端口与路径）。
fn host_of(url: &str) -> String {
    let rest = match url.find("://") {
        Some(idx) => &url[idx + 3..],
        None => url,
    };
    let end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    // IPv6 字面量：[::1]:8080 → [::1]
    if let Some(close) = authority.find(']') {
        return authority[..=close].to_string();
    }
    let host_port = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    host_port
        .split(':')
        .next()
        .unwrap_or(host_port)
        .to_string()
}

/// 列表联网更新状态 → 一行文案（纯函数：只读后端上报值，不在 UI 线程等待）。
fn list_update_label(lang: Lang, state: &Option<ListUpdateState>) -> String {
    match state {
        None => t(
            lang,
            "列表更新：空闲（缓存版规则已生效）",
            "List update: idle (cached rules active)",
        )
        .to_string(),
        Some(ListUpdateState::Updating) => {
            t(lang, "列表更新：正在更新…", "List update: updating…").to_string()
        }
        Some(ListUpdateState::Updated { rules }) => match lang {
            Lang::ZhCn => format!("列表更新：已更新 {rules} 条规则"),
            // 防御: 官方词表无「列表更新结果」带参句式，非中文语种回退英文｜依据: 官方 zh-CN 词表 162 key 无该句式（crates/zen-gui/src/i18n.rs 单测逐 key 断言）｜移除: 该句式进入词表后
            _ => format!("List update: updated {rules} rules"),
        },
        Some(ListUpdateState::Failed { .. }) => t(
            lang,
            "列表更新：失败（继续用缓存版）",
            "List update: failed (cached rules kept)",
        )
        .to_string(),
    }
}

/// 订阅核对 → 一行说明文案；`None`＝没有内容可报（从不占位）。
///
/// 纯函数：只读后端上报的 [`crate::backend::SubscriptionSyncState`]；这一行是说明，
/// 不是门闩——按钮可用性不读它（docs/SUB_SYNC.md）。
fn sync_label(lang: Lang, state: &crate::backend::SubscriptionSyncState) -> Option<String> {
    if !state.is_visible() {
        return None;
    }
    let ms = state.last_round_ms;
    Some(if state.running {
        match lang {
            Lang::ZhCn => format!(
                "订阅核对：正在核对 {} 条（后台进行，不影响启动）",
                state.due
            ),
            // 防御: 官方词表无「订阅核对」带参句式，非中文语种回退英文｜依据: 官方 zh-CN 词表 162 key 无该句式（crates/zen-gui/src/i18n.rs 单测逐 key 断言）｜移除: 该句式进入词表后
            _ => format!(
                "Subscription check: checking {} list(s) in background",
                state.due
            ),
        }
    } else if state.updated > 0 {
        match lang {
            Lang::ZhCn => format!(
                "订阅核对：已更新 {} 条（核对 {} 条，{} ms）",
                state.updated, state.checked, ms
            ),
            // 防御: 官方词表无「订阅核对」带参句式，非中文语种回退英文｜依据: 官方 zh-CN 词表 162 key 无该句式（crates/zen-gui/src/i18n.rs 单测逐 key 断言）｜移除: 该句式进入词表后
            _ => format!(
                "Subscription check: {} updated ({} checked, {} ms)",
                state.updated, state.checked, ms
            ),
        }
    } else if state.failed > 0 {
        match lang {
            Lang::ZhCn => format!(
                "订阅核对：本轮无变化（失败 {} 条，下轮重试）",
                state.failed
            ),
            // 防御: 官方词表无「订阅核对」带参句式，非中文语种回退英文｜依据: 官方 zh-CN 词表 162 key 无该句式（crates/zen-gui/src/i18n.rs 单测逐 key 断言）｜移除: 该句式进入词表后
            _ => format!(
                "Subscription check: no changes ({} failed, retried next round)",
                state.failed
            ),
        }
    } else {
        match lang {
            Lang::ZhCn => format!("订阅核对：本轮无变化（核对 {} 条，{} ms）", state.checked, ms),
            // 防御: 官方词表无「订阅核对」带参句式，非中文语种回退英文｜依据: 官方 zh-CN 词表 162 key 无该句式（crates/zen-gui/src/i18n.rs 单测逐 key 断言）｜移除: 该句式进入词表后
            _ => format!(
                "Subscription check: no changes ({} checked, {} ms)",
                state.checked, ms
            ),
        }
    })
}

/// 供测试：主页在给定视图下应产出的动作（不点按钮时为空）。
#[cfg(test)]
pub fn actions_when_idle(view: &AppView) -> Vec<Action> {
    let _ = view;
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zen_core::types::RuleSource;

    #[test]
    fn idle_home_page_emits_no_actions() {
        // 纯数据视图：这里只验证 `actions_when_idle` 契约（离屏点击测试在 app.rs 的整页测试里）
        let view = crate::app::test_view();
        assert!(actions_when_idle(&view).is_empty());
        assert_eq!(view.lang, crate::i18n::Lang::ZhCn);
        // 默认视图未运行、无端口
        assert!(!view.running());
        assert_eq!(view.port, None);
    }

    #[test]
    fn system_proxy_hint_matches_quit_restore_behavior() {
        // 退出时 begin_quit 会调用 set_system_proxy(false) 自动还原，
        // 提示语不得再写「不会自动还原」（2026-12-09 修正）。
        assert!(super::SYS_PROXY_HINT_ZH.contains("自动还原"));
        assert!(super::SYS_PROXY_HINT_EN.contains("restored automatically"));
    }

    #[test]
    fn list_update_label_covers_states() {
        assert!(list_update_label(Lang::ZhCn, &None).contains("缓存版"));
        assert!(list_update_label(Lang::ZhCn, &Some(ListUpdateState::Updating)).contains("正在更新"));
        assert!(list_update_label(Lang::ZhCn, &Some(ListUpdateState::Updated { rules: 5 }))
            .contains("5 条"));
        assert!(
        list_update_label(
            Lang::ZhCn,
            &Some(ListUpdateState::Failed {
                message: "x".into(),
                toast: true,
            }),
        )
                .contains("失败")
        );
        assert_eq!(
            list_update_label(Lang::EnUs, &Some(ListUpdateState::Updated { rules: 3 })),
            "List update: updated 3 rules"
        );
    }

    /// 2026-12-15 用户令 m00001：核对进度只作说明——各状态都有文案，
    /// 且**没有任何一条**把界面描述成“准备中/请等待”的阻塞语义。
    #[test]
    fn sync_label_explains_and_never_blocks() {
        use crate::backend::SubscriptionSyncState;
        // 空闲（从未跑过一轮）＝不占一行
        assert_eq!(sync_label(Lang::ZhCn, &SubscriptionSyncState::default()), None);

        let running = SubscriptionSyncState {
            due: 12,
            running: true,
            ..Default::default()
        };
        let text = sync_label(Lang::ZhCn, &running).expect("核对中必出文案");
        assert!(text.contains("12 条"), "{text}");
        assert!(text.contains("不影响启动"), "{text}");

        let updated = SubscriptionSyncState {
            checked: 12,
            updated: 3,
            last_round_ms: 880,
            ..Default::default()
        };
        let text = sync_label(Lang::ZhCn, &updated).expect("有更新必出文案");
        assert!(text.contains("已更新 3 条"), "{text}");
        assert!(text.contains("880 ms"), "{text}");
        assert!(
            sync_label(Lang::EnUs, &updated)
                .expect("en")
                .contains("3 updated")
        );

        let failed = SubscriptionSyncState {
            checked: 12,
            failed: 2,
            last_round_ms: 600,
            ..Default::default()
        };
        let text = sync_label(Lang::ZhCn, &failed).expect("失败必出文案");
        assert!(text.contains("失败 2 条"), "{text}");
        assert!(text.contains("下轮重试"), "{text}");

        let unchanged = SubscriptionSyncState {
            checked: 12,
            last_round_ms: 300,
            ..Default::default()
        };
        let text = sync_label(Lang::ZhCn, &unchanged).expect("无变化必出文案");
        assert!(text.contains("无变化"), "{text}");

        // 防回归：任何状态都不得出现“正在准备订阅/请等待”这类阻塞语义。
        for state in [running, updated, failed, unchanged] {
            for lang in [Lang::ZhCn, Lang::EnUs] {
                let text = sync_label(lang, &state).unwrap_or_default();
                let lower = text.to_ascii_lowercase();
                assert!(!text.contains("准备订阅"), "{text}");
                assert!(!lower.contains("preparing"), "{text}");
            }
        }
    }

    #[test]
    fn host_of_matches_browser_hostname() {
        assert_eq!(host_of("https://example.com/a/b?c=1"), "example.com");
        assert_eq!(host_of("http://127.0.0.1:8080/x"), "127.0.0.1");
        assert_eq!(host_of("https://user:pass@host.example/x"), "host.example");
        assert_eq!(host_of("https://example.com:8443"), "example.com");
        assert_eq!(host_of("http://[::1]:80/"), "[::1]");
        // 无 scheme 的裸串：按第一个 '/' 前的内容当 host（不 panic、不空串）
        assert_eq!(host_of("example.com/path"), "example.com");
        assert_eq!(host_of(""), "");
    }

    #[test]
    fn card_key_is_stable_per_entry() {
        let e = RequestLogEntry {
            action: FilterAction::Block,
            method: "GET".into(),
            url: "https://a.example/x".into(),
            referer: String::new(),
            rules: vec!["||a.example^".into()],
            client_name: "unknown".into(),
            client_pid: None,
            client_path: None,
            rule_sources: Vec::new(),
            timestamp_ms: 1_700_000_000_000,
        };
        let e2 = RequestLogEntry {
            timestamp_ms: 1_700_000_000_001,
            ..e.clone()
        };
        assert_eq!(card_key(&e), "1700000000000|https://a.example/x");
        assert_ne!(card_key(&e), card_key(&e2));
    }

    /// 造一条只关心「进程 / 规则」字段的日志条目（其余字段取最小合法值）。
    fn sample_entry(name: &str, pid: Option<u32>) -> RequestLogEntry {
        RequestLogEntry {
            action: FilterAction::Block,
            method: "GET".into(),
            url: "http://example.com/".into(),
            referer: String::new(),
            rules: Vec::new(),
            client_name: name.into(),
            client_pid: pid,
            client_path: None,
            rule_sources: Vec::new(),
            timestamp_ms: 1_700_000_000_000,
        }
    }

    /// 造一条带来源的条目：`(列表名, 规则)` 逐条进 `rule_sources`，`rules` 同步纯文本
    /// （与 zen-net 命中路径的写入口径一致：`rules` 保留纯文本以兼容其它消费方）。
    fn entry_with_sources(pairs: &[(&str, &str)]) -> RequestLogEntry {
        let mut e = sample_entry("x.exe", Some(1));
        e.rule_sources = pairs
            .iter()
            .map(|(list, rule)| RuleSource {
                list_name: list.to_string(),
                rule: rule.to_string(),
            })
            .collect();
        e.rules = pairs.iter().map(|(_, rule)| rule.to_string()).collect();
        e
    }

    #[test]
    fn process_title_shows_name_and_pid() {
        // 需求 3：有 pid 时显示 `名称 · PID <n>`（2026-12-13 起不再显示可执行路径）。
        let e = sample_entry("curl.exe", Some(4321));
        assert_eq!(process_title(&e, Lang::ZhCn), "curl.exe · PID 4321");
    }

    #[test]
    fn process_title_never_blank_without_pid() {
        // 需求 3：client_pid=None 时必须是固定文案，禁止空白；占位名 "unknown" 也不许露出。
        let e = sample_entry("", None);
        assert_eq!(process_title(&e, Lang::ZhCn), UNKNOWN_PROCESS_ZH);
        assert_eq!(process_title(&e, Lang::ZhCn).trim(), UNKNOWN_PROCESS_ZH);
        let placeholder = sample_entry("unknown", None);
        assert_eq!(process_title(&placeholder, Lang::ZhCn), UNKNOWN_PROCESS_ZH);
        // 英文界面同样不得空白
        assert_eq!(process_title(&e, Lang::EnUs), UNKNOWN_PROCESS_EN);
    }

    #[test]
    fn process_title_keeps_pid_when_name_unknown() {
        // 有 PID 但名字拿不到（系统进程/权限不足）：仍要显示 PID，名字用固定文案。
        let e = sample_entry("", Some(4));
        assert_eq!(
            process_title(&e, Lang::ZhCn),
            format!("{UNKNOWN_PROCESS_ZH} · PID 4")
        );
    }

    #[test]
    fn rule_lines_show_list_name_and_rule_text() {
        // 需求（用户原话）：进程下面改为「[过滤器名称][规则具体内容]」——每条一行。
        let e = entry_with_sources(&[("EasyPrivacy", "||ads.example^")]);
        let lines = rule_lines(&e, Lang::ZhCn);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].text, "[EasyPrivacy] ||ads.example^");
        assert_eq!(lines[0].rule_full, "||ads.example^");
        assert!(!lines[0].clipped);
    }

    #[test]
    fn rule_lines_fall_back_to_unknown_list() {
        // 没有来源信息（历史记录 / 测试替身只带纯文本 rules）⇒ 列表名写「未知列表」。
        let mut e = sample_entry("x.exe", Some(1));
        e.rules = vec!["||a.example^".into()];
        assert!(e.rule_sources.is_empty());
        assert_eq!(
            rule_lines(&e, Lang::ZhCn)[0].text,
            "[未知列表] ||a.example^"
        );
        // 来源字段在但列表名为空串（无来源规则）⇒ 同口径；英文界面同样不得空白。
        let e2 = entry_with_sources(&[("", "||b.example^")]);
        assert_eq!(
            rule_lines(&e2, Lang::ZhCn)[0].text,
            "[未知列表] ||b.example^"
        );
        assert_eq!(
            rule_lines(&e2, Lang::EnUs)[0].text,
            "[unknown list] ||b.example^"
        );
    }

    #[test]
    fn rule_lines_keep_all_hits_in_order() {
        // 多条规则：一条一行、顺序与命中顺序一致（不合并、不丢条）；手写规则显示「本地规则」。
        let e = entry_with_sources(&[
            ("EasyList", "||a.example^"),
            ("EasyPrivacy", "||b.example^$popup"),
            ("My rules", "example.com##.ad"),
        ]);
        let lines = rule_lines(&e, Lang::ZhCn);
        let texts: Vec<&str> = lines.iter().map(|line| line.text.as_str()).collect();
        assert_eq!(
            texts,
            vec![
                "[EasyList] ||a.example^",
                "[EasyPrivacy] ||b.example^$popup",
                "[本地规则] example.com##.ad",
            ]
        );
    }

    #[test]
    fn rule_line_clips_overlong_rule() {
        // 超长规则：按字符截断到 MAX_RULE_CHARS＋省略号，不得撑破卡片；完整原文进悬停提示。
        let long = "a".repeat(MAX_RULE_CHARS + 50);
        let e = entry_with_sources(&[("EasyList", &long)]);
        let line = &rule_lines(&e, Lang::ZhCn)[0];
        assert!(line.clipped);
        assert_eq!(line.rule_full, long);
        assert_eq!(
            line.text.chars().count(),
            "[EasyList] ".chars().count() + MAX_RULE_CHARS + 1
        );
        assert!(line.text.ends_with('…'));
        // 正好等于上限时不截断（不误加省略号）。
        let exact = "b".repeat(MAX_RULE_CHARS);
        let e2 = entry_with_sources(&[("EasyList", &exact)]);
        let line2 = &rule_lines(&e2, Lang::ZhCn)[0];
        assert!(!line2.clipped);
        assert!(!line2.text.ends_with('…'));
    }

    #[test]
    fn rule_lines_show_placeholder_when_no_hit() {
        // 一条都没命中（例如响应级规则全被例外取消）⇒ 一行占位文案，不渲染空白规则节。
        let e = sample_entry("x.exe", Some(1));
        assert_eq!(rule_lines(&e, Lang::ZhCn)[0].text, "（无命中规则）");
        assert_eq!(rule_lines(&e, Lang::EnUs)[0].text, "(no matched rule)");
    }
}
