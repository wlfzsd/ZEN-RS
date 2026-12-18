//! 应用编排（SA3）：GUI 唯一入口。
//!
//! 对应 Go `internal/app/app.go`（启停代理/系统代理联动）、`filter.go`（规则装载）、
//! `filterupdate.go`（后台刷新）。
//!
//! 设计要点：
//! - `App::new()` **不创建 tokio runtime**（GUI 负责传运行时）；若在 async 上下文里创建，
//!   只记下 `Handle::try_current()` 备用。
//! - 规则引擎通过 `zen_filter::RulesBackend` 抽象接入 `zen_rules::NetworkRules`：
//!   `zen-filter` 默认构建不编译 zen-rules（SA2 的 `real-rules` feature 关闭），
//!   所以这里写一个本地的 `ZenRulesAdapter`（与 `zen-filter/src/rules_backend.rs:108-171`
//!   的 `ZenRulesBackend` 逐方法对应）。lead 若在 `zen-net/Cargo.toml` 启用
//!   `zen-filter/real-rules`，可把 `ZenRulesAdapter` 换成 `zen_filter::rules_backend::ZenRulesBackend`
//!   ——只改 `build_engine` 一处（报告里列为接线点）。
//! - 过滤列表抓取用 hyper 客户端手写实现（`HyperFetcher`）：workspace 的 hyper-util 没启用
//!   `client-proxy`/高层 `client` 封装，列表下载只需 GET + 重定向，手写成本低于加依赖。

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    CONNECTION, ETAG, HOST, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, LOCATION, USER_AGENT,
};
use http::{HeaderMap, Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use url::Url;
use zen_core::config::{ConfigStore, LegacyUpstreamImport, ResolvedUpstream, UpstreamSource};
use zen_core::error::{ErrorKind, ZenError};
use zen_core::stats::Stats;
use zen_core::types::{FilterAction, ReqInfo, ResInfo};
use zen_core::{zlog_debug, zlog_info, zlog_warn, zlog_error};

use crate::cert::{prepare_shared_ca_dir, CertAuthority};
use crate::approute::{AppDecision, AppRouter, AppRouting};
use crate::proxy::connect;
use crate::proxy::server::{BoxErr, ProxyHandle, ProxyOptions, RespBody, Timeouts};
use crate::proxy::upstream::{UpstreamKind, UpstreamProxy, UpstreamStream, UpstreamTlsOptions};
use crate::proxy::{
    BlockPage, BoxedStream, FilterDecision, RequestFilter, TlsTerminator, UpstreamTunnel,
};

/// 过滤列表下载的重定向上限（Go `fetchreader.go` 用 `http.Client` 默认 10 次；这里收紧）。
const MAX_LIST_REDIRECTS: usize = 5;
/// 过滤列表下载读超时（Go 的 fetch 走 context 超时；这里给单次抓取兜底）。
const LIST_FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// 订阅核对一轮最多同时进行的条数。
///
/// 为什么是 2：核对绝大多数是 HEAD/条件 GET（毫秒级），只有“内容真变了的列表”才下载；
/// 2 路足以在一小时内覆盖几十条列表，又与代理转发抢带宽/内存最少（用户令 m00001 ⑤）。
const SYNC_CONCURRENCY: usize = 2;
/// 订阅同步器查看“有没有到期列表”的节拍（真正的联网间隔由每列表 `last_checked_at` 决定）。
const SYNC_TICK: Duration = Duration::from_secs(30);
// 订阅核对间隔的缺省值直接用 `zen_core::config::DEFAULT_FILTER_UPDATE_INTERVAL_HOURS`
// （2 小时，用户令 m01156；Go 原版 1 小时，本移植按用户明示改）；缓存有效期是 `ListStore::DEFAULT_TTL_SECS`
// （24 小时），两者互不影响（用户令 m00001 ③）。
/// 首轮延迟：进程启动后先让窗口/按钮就绪，再开始静默核对。
const SYNC_FIRST_DELAY: Duration = Duration::from_secs(6);

/// 上游代理镜像写入的标准代理环境变量（Go `internal/proxy/upstreamchain.go:144`）。
const UPSTREAM_ENV_NAMES: [&str; 4] = ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"];

/// 这些变量是否由本进程设置过（Go `upstreamchain.go:131` 的 `upstreamEnvOwned`）：
/// 只清理自己设过的，用户/系统原有的 `HTTP_PROXY` 永远不动。
static UPSTREAM_ENV_OWNED: AtomicBool = AtomicBool::new(false);

/// 可热替换的过滤器槽（`App::filter`；代理侧经 [`SharedFilter`] 读它）。
type SharedFilterSlot = Arc<RwLock<Arc<dyn RequestFilter>>>;

/// 引擎热替换的代际控制（2026-12-10 修复竞态：后台列表更新用旧配置快照覆盖刚生效的开关）。
///
/// 两个单调计数器 + 一把微秒级锁，保证"后开工的构建"永远压过"先开工的构建"：
/// * `config`：用户触发重载（[`App::reload_rules`]）时 +1；后台列表更新开工时记下它，
///   完成时若发现它已前进，说明自己用的配置快照过期，必须丢弃旧引擎重新构建；
/// * `build`：每次建引擎**之前**分配装载序号；[`EngineGate::install`] 只接受
///   `sequence >= installed` 的引擎，于是旧快照引擎即使晚到也上不了槽；
/// * 检查序号与换槽在同一临界区（一次原子读 + 一次指针交换，不跨 await、微秒级）。
struct EngineGate {
    config: AtomicU64,
    build: AtomicU64,
    installed: AtomicU64,
    apply: parking_lot::Mutex<()>,
}

/// 换槽结果（BUG-25 提速②，2026-12-11）。
///
/// 为什么要返回"被换下来的旧过滤器"而不是就地释放：95 万规则时释放一棵冻结规则树
/// 实测约 450ms（`RELOAD_STAGES swap_ms=452`），压在 `reload_rules` 返回前就是白等。
/// 调用方把 `released` 交给 [`release_deferred`] 在后台线程释放，语义不变——
/// 槽位在替换瞬间就不再引用旧引擎，在途请求各持自己的 `Arc`，引用计数保证不会提前释放。
struct InstallOutcome {
    /// 是否真正换槽（`false`＝已有更新的引擎在槽，本次不覆盖）。
    installed: bool,
    /// 待释放对象：换槽成功＝被换下的旧过滤器；序号过期＝本次没装进去的新引擎。
    released: Option<Arc<dyn RequestFilter>>,
}

impl EngineGate {
    fn new() -> Self {
        Self {
            config: AtomicU64::new(0),
            build: AtomicU64::new(0),
            installed: AtomicU64::new(0),
            apply: parking_lot::Mutex::new(()),
        }
    }

    /// 用户重载开始：配置代际 +1；此后读到的配置归属新代际。
    fn bump_config(&self) -> u64 {
        self.config.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn config_generation(&self) -> u64 {
        self.config.load(Ordering::SeqCst)
    }

    /// 建引擎前分配装载序号（同代际内也单调递增）。
    fn next_build(&self) -> u64 {
        self.build.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// 装引擎：序号不低于当前已装序号才生效；返回是否真正换槽 + 待释放对象。
    fn install(
        &self,
        filter: &SharedFilterSlot,
        whitelist_port: &Arc<AtomicU16>,
        engine: Arc<zen_filter::FilterEngine>,
        sequence: u64,
    ) -> InstallOutcome {
        let _guard = self.apply.lock();
        let installed = self.installed.load(Ordering::SeqCst);
        let candidate: Arc<dyn RequestFilter> = Arc::new(FilterAdapter {
            engine,
            whitelist_port: whitelist_port.clone(),
        });
        if sequence < installed {
            zlog_info!(
                "丢弃过期引擎：装载序号 {sequence} < 已装 {installed}（较新构建已生效，不覆盖用户最新配置）"
            );
            return InstallOutcome {
                installed: false,
                released: Some(candidate),
            };
        }
        let previous = std::mem::replace(
            &mut *filter
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            candidate,
        );
        self.installed.store(sequence, Ordering::SeqCst);
        InstallOutcome {
            installed: true,
            released: Some(previous),
        }
    }
}

/// 在后台线程释放旧引擎（见 [`InstallOutcome`]；分配/释放工作量不变，只挪出关键路径）。
///
/// 无 tokio 运行时（同步单测）时退化成独立线程：那也一样不阻塞调用方。
fn release_deferred(filter: Option<Arc<dyn RequestFilter>>) {
    let Some(filter) = filter else { return };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(move || drop(filter));
    } else {
        std::thread::spawn(move || drop(filter));
    }
}

/// GUI 唯一入口：配置、统计、规则引擎、代理句柄的编排。
pub struct App {
    config: Arc<ConfigStore>,
    stats: Arc<Stats>,
    /// 当前规则引擎（`reload_rules`/后台刷新会整体替换）。
    ///
    /// 用 `Arc<RwLock<..>>` 而不是裸 `RwLock`：代理侧拿的是 [`SharedFilter`] 句柄，
    /// 每次请求读一次当前引擎，于是换引擎**不需要重启监听**（换端口时仍需要重启）。
    filter: Arc<RwLock<Arc<dyn RequestFilter>>>,
    /// 后台列表刷新是否在进行（防止并发 start/reload 重复联网）。
    refreshing: Arc<AtomicBool>,
    /// 引擎代际控制（配置代际 / 装载序号），见 [`EngineGate`]。
    engine_gate: Arc<EngineGate>,
    /// 过滤列表磁盘缓存目录（启动/重载/后台更新共用；测试注入临时目录）。
    filter_cache_dir: PathBuf,
    /// 当前已装引擎所基于的磁盘缓存指纹（每个启用列表及其 `!#include` 子列表）。
    ///
    /// 用途（内存峰值修复的 fail-safe 判据，docs/MEM_PEAK_FIX.md）：后台刷新除了比
    /// "本次下载是否带来新正文"，还要比"刷新后的缓存指纹 vs 建引擎时的指纹"——后者
    /// 才能发现**缓存里已经有当前引擎没装载过的内容**（另一写入方只写缓存不换引擎、
    /// 上次建引擎时该列表缺失、缓存被外部工具改写等）。`None`＝无法证明未变，下次
    /// 刷新必须重建（宁可多建一次，也不静默漏更新）。
    engine_list_snapshot: Arc<parking_lot::Mutex<Option<Vec<zen_filter::ListCacheDigest>>>>,
    /// 过滤列表联网更新状态（“保存并重载”先热换缓存版，下载状态供 GUI 状态页/toast）。
    list_update: Arc<parking_lot::Mutex<ListUpdateStatus>>,
    /// 订阅同步进度（进程启动即跑；只做后台核对，界面不等待它，docs/SUB_SYNC.md）。
    ///
    /// 与 `list_update` 分开：同步器是**常驻**的核对节拍，“保存并重载”的手动更新是另一套状态。
    sync: Arc<parking_lot::Mutex<SubscriptionSyncStatus>>,
    /// 订阅同步器是否已启动（幂等闸门：`App::new` 可被重复构造，但同步器只起一个）。
    sync_started: AtomicBool,
    /// 每列表的失败退避：URL →（连续失败次数, 下次允许尝试的 Unix 秒）。
    ///
    /// 只在内存里、不写盘：断网时避免每 30 秒把全部列表重打一遍；进程重启后最多立刻重试
    /// 一次，不值得为此增加磁盘写（用户令 m00001 “不要频繁写盘”）。
    sync_backoff: Arc<parking_lot::Mutex<std::collections::HashMap<String, (u32, i64)>>>,
    ca: Arc<CertAuthority>,
    /// 生效上游隧道。每次代理启动时按「`ZEN_UPSTREAM_PROXY` > 设置」重解析
    /// （`upstreamchain.go:118-126`，作用于下一个代理实例），所以是可替换槽。
    upstream: RwLock<Option<Arc<dyn UpstreamTunnel>>>,
    proxy: Mutex<Option<ProxyHandle>>,
    /// 监听端口；0 表示未运行（`port()` 用 Option 暴露）。
    port: AtomicU16,
    /// 本进程是否「由我们改写了系统代理」（= 需要负责还原）。
    ///
    /// 为什么要有它（2026-12-09 深度校验 b12/N-04）：`stop()` 原来完全不碰系统代理，
    /// 而 GUI 的「停止/关窗」只调 `stop()`，于是停掉代理后 Windows 仍把全机流量发给
/// 一个已关闭的端口（浏览器全部 ERR_PROXY_CONNECTION_FAILED）。现在由本进程记账：
    /// 我们开过系统代理 → `stop()` 必须负责还原；用户自己开的（没记过账）则不碰。
    sysproxy_owned: AtomicBool,
    /// 运行中的 PAC 服务（开启系统代理时创建）。
    ///
    /// 为什么必须有它（N-06，2026-12-09 深度校验）：Go 的默认系统代理机制是
    /// **PAC**（`internal/sysproxy/manager.go:3-10` 说明 ProxyOverride 只有约 2000
    /// 字符上限，PAC 能写到 1MB），而本移植此前只走固定代理、`pac::serve_pac`
    /// 一次都没被调用——配置项 `proxy.pacPort` 自然也就无效。现在按 Go 语义接线：
    /// 开系统代理 → 起 PAC 服务 → `AutoConfigURL` 指向它。
    pac: Mutex<Option<PacServer>>,
    /// 创建 App 时所在的 tokio 运行时。
    ///
    /// `App::new()` 本身不创建运行时；GUI 在 `runtime.enter()` 作用域内创建后端，这里记下句柄，
    /// 供 [`App::spawn_subscription_sync`] 在**进程启动时**把订阅同步任务挂到该运行时上
    /// （2026-12-14 起用于启动预取，2026-12-15 起改由常驻同步器使用，见 docs/SUB_SYNC.md）。
    runtime: Option<tokio::runtime::Handle>,
    /// 最近一次只读更新检查结果（`check_for_update` 与后台排期任务写入，GUI 随时读取）。
    ///
    /// 为什么是 `parking_lot::Mutex`：GUI/eframe 线程要同步读（不能 await），
    /// 后台 async 任务只持锁做一次拷贝，临界区只有字段赋值，不跨 await。
    update: Arc<parking_lot::Mutex<Option<zen_core::update::UpdateCheck>>>,
    /// 更新检查单飞锁 + 60s 短窗合并戳：GUI 启动检查与定时检查共享同一个实例，
    /// 避免同时到点时重复请求/重复下载（2026-12-17，见 [`crate::selfupdate::coalesce_check`]）。
    update_runner: Arc<crate::selfupdate::UpdateCheckRunner>,
    /// 自动检查是否已排期（`start()` 可被重复调用，避免叠加定时任务）。
    /// 用 `Arc` 是因为后台任务在策略离开 automatic 退出时要把它复位，允许再次开启时重新排期。
    update_scheduled: Arc<AtomicBool>,
    /// 按应用分流表（`proxy.routing.apps`）；`None`＝未配置，代理侧不查进程（零开销）。
    ///
    /// 在 [`App::new`] 时按配置构建一次。运行期修改 `routing.apps` 需重启代理才生效
    /// （GUI 的 routing 设置目前只在启动时读取，已列入实施报告的未覆盖项）。
    app_routing: Option<Arc<AppRouting>>,
    /// 拦截页"临时放行"服务的端口；0＝未运行（拦截页链接退化，不误跳到别处）。
    whitelist_port: Arc<AtomicU16>,
    /// 运行中的白名单服务句柄（随代理启停）。
    whitelist: Mutex<Option<crate::whitelist::WhitelistServer>>,
    /// 最近一次重载的分段耗时（诊断；重载路径写，探针/测试读）。
    ///
    /// 为什么是 `parking_lot::Mutex`：GUI 线程要同步读（不能 await），重载只做一次
    /// 字段赋值，临界区微秒级、不跨 await。
    reload_stages: Arc<parking_lot::Mutex<Option<ReloadStages>>>,
    /// 槽内引擎的"装载输入指纹"（配置摘要 + 缓存正文摘要）。
    ///
    /// 用途（BUG-25 提速①）：保存后重载先比这份指纹与当前输入，完全一致就跳过重建
    /// （用同一份输入重建必然得到同一套规则）。`None`＝基线与槽内引擎不同源，
    /// 不能据它跳过（宁可多建一次）。
    engine_inputs: Arc<parking_lot::Mutex<Option<EngineInputs>>>,
}

/// 一次建引擎的"装载输入"指纹（BUG-25 提速①，2026-12-11）。
///
/// 相等 ⇒ 用同一份输入重建必然得到同一套规则，可跳过重建（省掉一次 4s 级全量装载）。
/// 两个分量缺一不可：
/// * `config_hash`：启用列表的（名称/URL/启用位/信任标记）+ 用户规则 + `regexFallback`
///   ——这几项参与建引擎（`add_list_url`/`add_list_text`/`Rule::parse` 期读 regexFallback）；
/// * `snapshot`：`list_cache_snapshot` 的正文摘要（长度+哈希，含 `!#include` 子列表）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct EngineInputs {
    config_hash: u64,
    snapshot: Option<Vec<zen_filter::ListCacheDigest>>,
}

/// 保存后重载能否跳过全量重建（BUG-25 提速①）：只有"能证明与槽内引擎同源"才返回 `true`。
///
/// * 没有基线（进程刚起、槽里引擎不是本进程按可追踪输入装进去的）⇒ 不能跳；
/// * 缓存指纹读不出（`None`＝有列表正文缺失/长度不符）⇒ 无法证明未变，不能跳；
/// * 配置侧输入与缓存正文指纹逐项相等 ⇒ 现在重建只会逐字节复现槽里那个，可以跳。
fn reload_can_skip(baseline: Option<&EngineInputs>, now: &EngineInputs) -> bool {
    now.snapshot.is_some() && baseline == Some(now)
}

/// 过滤列表联网更新状态（GUI 状态页/toast 用；`Idle` 表示无进行中的更新）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ListUpdateStatus {
    /// 空闲：没有进行中的更新，也没有未消费的完成/失败结果。
    #[default]
    Idle,
    /// 正在后台联网更新（当前引擎仍是缓存版，界面可用）。
    Updating,
    /// 更新完成并已热替换（`rules` 为刷新后的规则条数）。
    Updated { rules: u64 },
    /// 更新失败（缓存版继续生效，不回退）。
    /// `toast`：是否值得弹给用户。后台（启动/周期）失败只记日志——缓存版照常生效，
    /// 每次启动都弹「列表更新失败」是噪音（用户 2026-12-13 口径：正常应直接用缓存，
    /// 不该在启动时报错）；手动「保存并重载」才弹。
    Failed { message: String, toast: bool },
}

/// 订阅同步进度（GUI 状态页读它；**不参与**启动按钮的可用性判断）。
///
/// 写侧只有 [`App::spawn_subscription_sync`] 起的常驻后台任务；界面线程每 400ms 读一次
/// 快照（`parking_lot::Mutex` 临界区只做字段赋值，不跨 await）。
/// 核对是静默的：失败不弹 toast，只在日志 WARN + 状态页显示（用户令 m00001）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubscriptionSyncStatus {
    /// 最近一轮到期的订阅条数（0＝本轮没有到期项，一个请求都没发）。
    pub due: usize,
    /// 最近一轮已核对条数（含“未变”与“已更新”）。
    pub checked: usize,
    /// 最近一轮内容确实变化的条数。
    pub updated: usize,
    /// 最近一轮失败条数（失败列表按指数退避，不影响缓存继续服务）。
    pub failed: usize,
    /// 是否有一轮正在跑。
    pub running: bool,
    /// 最近一轮开始的 Unix 秒（0＝还没跑过）。
    pub last_round_at: i64,
    /// 最近一轮耗时（毫秒）。
    pub last_round_ms: u64,
}

impl SubscriptionSyncStatus {
    /// 是否空闲（没有在跑的核对轮）。
    pub fn is_idle(&self) -> bool {
        !self.running
    }
}

/// 单个过滤列表的装载耗时（诊断用；`ms` 含读缓存+解析+入库+正则编译）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadListStage {
    pub name: String,
    pub ms: u64,
    pub rules: u64,
    pub exceptions: u64,
}

/// 一次「保存并重载（缓存版重建）」的分段耗时（毫秒），字段顺序＝流水线顺序。
///
/// 为什么要有它（BUG-25 提速，2026-12-11）：重载耗时约 5s 时从日志看不出慢在哪一段，
/// 任何优化都是猜。这里在重载路径每个阶段边界埋一次 `Instant`，输出一行结构化日志
/// `RELOAD_STAGES …`，并用 [`App::last_reload_stages`] 暴露给探针（机读，不解析日志）。
///
/// 口径（与 docs/LOAD_PERF.md 的库级探针不同）：本结构是**生产链路**实测——含
/// `ListStore` 读缓存与克隆、`!#include` 展开、指纹读取、换槽与统计；不含 GUI 事件
/// 循环与后台联网刷新（`spawn_list_update` 起的异步任务，不在 reload 返回前完成）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReloadStages {
    /// 总耗时（从 `reload_rules` 进入到最后返回）。
    pub total_ms: u64,
    /// 列表缓存指纹：读全部缓存正文 + 哈希（`list_cache_snapshot`）。
    pub snapshot_ms: u64,
    /// 逐列表装载累加（读文件/解析/入库/编译正则都在里面，见 `lists` 拆账）。
    pub load_ms: u64,
    /// `$badfilter` 结算。
    pub badfilter_ms: u64,
    /// 覆盖去重（内部含冻结点：compact + 发布只读快照）。
    pub dedup_ms: u64,
    /// 规则树/列表收缩（冻结前）。
    pub compact_ms: u64,
    /// `engine.finalize()` 汇总（日志与计数；冻结后其中三件事均为空转）。
    pub finalize_ms: u64,
    /// 发布快照（`EngineGate::install` 换槽；代理下一次请求即生效）。
    pub swap_ms: u64,
    /// 统计写入 + 重载完成日志。
    pub stats_ms: u64,
    /// 每个启用列表的耗时（按装载顺序）。
    pub lists: Vec<ReloadListStage>,
    /// `true`＝本次重载跳过了重建（输入未变，沿用当前引擎），各分段为 0。
    pub skipped: bool,
    /// 规则正文**内容指纹**（诊断；仅 `ZEN_RELOAD_DIAG_HASH=1` 时计算，默认 0）。
    ///
    /// 算法：`NetworkRules::all_rule_texts()` 排序后逐条喂 `DefaultHasher`（固定键，
    /// 跨进程稳定）。用途＝等价性对拍：两次构建/优化前后的规则集合只要哈希相同，
    /// 就说明装载内容逐字一致（`rule_texts` 是参与哈希的条数）。
    /// 不默认计算的原因：95 万条 `String` 克隆+排序约 0.3s，不能进生产热路径。
    pub rules_hash: u64,
    /// 参与 `rules_hash` 的规则条数（诊断；未开诊断＝0）。
    pub rule_texts: u64,
}

/// 一个运行中的 PAC 服务句柄（端口 + 关闭信号 + 任务句柄）。
struct PacServer {
    port: u16,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

/// 执行配置迁移声明的配置外副作用（Go 在迁移函数体内直接调用 autostart 管理器；
/// 本移植把 zen-core → zen-net 的依赖反向拆成显式副作用，见
/// `crates/zen-core/src/migrations.rs` 模块注释）。
fn apply_migration_effects(effects: &[zen_core::migrations::MigrationEffect]) {
    use zen_core::migrations::MigrationEffect;

    for effect in effects {
        match effect {
            MigrationEffect::ReenableAutostart => match crate::autostart::autostart_enabled() {
                Ok(true) => {
                    let result = crate::autostart::set_autostart(false)
                        .and_then(|()| crate::autostart::set_autostart(true));
                    match result {
                        Ok(()) => zlog_info!("配置迁移：已刷新开机自启命令（禁用后重新启用）"),
                        Err(e) => zlog_warn!("配置迁移：刷新开机自启失败（继续启动）: {e}"),
                    }
                }
                Ok(false) => {
                    zlog_debug!("配置迁移：开机自启未启用，无需刷新命令");
                }
                Err(e) => zlog_warn!("配置迁移：读取开机自启状态失败（继续启动）: {e}"),
            },
        }
    }
}

/// 从配置构建按应用分流表（`proxy.routing.apps`）。
///
/// 规则30 自报三件套：生效值（规则条数+摘要）、来源（config/default）、被提升的配置值
/// （本路径**没有任何 max/min/clamp**，配置值原样使用，因此"被提升"恒为无）。
/// 非法模式/空进程名/重复进程名不会被静默丢弃：`AppRouter::from_pairs` 逐条告警。
/// `pub` 的原因：`crates/zen-net/tests/` 的集成测试要直接验证
/// 「apps 与 legacy app_paths 合并后两边都生效」（无需构造整个 `App`）。
pub fn build_app_routing_from_config(config: &ConfigStore) -> Option<Arc<AppRouting>> {
    let routing = config.routing();
    let mode = routing.mode;
    let apps = routing.apps;
    // 旧字段兼容：历史 GUI 只写 `app_paths`（引擎从不消费），apps 为空时按它合成规则，
    // 否则「排除 X」这类老配置在升级后会静默失效（2026-12-13 用户实测口径）。
    let mut pairs: Vec<(String, String)> = apps
        .iter()
        .map(|rule| (rule.process.clone(), rule.mode.clone()))
        .collect();
    // **合并而不是二选一**：apps 非空时仍要补齐 legacy `app_paths`。
    // 2026-12-14 用户实测事故：导入 Go 配置后 app_paths 有 4 条、apps 为空 → 生效；
    // 在新界面加 1 行后 apps=1，旧实现整段 `else` 把 app_paths 丢掉，4 条老规则静默失效，
    // 表现为"前后两次测试结果不一致"（同一个程序有时被拦、有时不被拦）。
    let legacy_mode = match mode {
        zen_core::config::RoutingMode::Allowlist => "proxy",
        zen_core::config::RoutingMode::Blocklist => "direct",
    };
    let mut legacy_added = 0usize;
    for path in &routing.app_paths {
        let selector = path.trim();
        if selector.is_empty() {
            continue;
        }
        let covered = pairs
            .iter()
            .any(|(existing, _)| existing.trim().eq_ignore_ascii_case(selector));
        if !covered {
            pairs.push((selector.to_string(), legacy_mode.to_string()));
            legacy_added += 1;
        }
    }
    if legacy_added > 0 {
        zlog_info!(
            "按应用分流：从 legacy app_paths 补充 {legacy_added} 条规则（apps 已有 {} 条，共 {} 条）",
            apps.len(),
            pairs.len()
        );
    }
    let (router, warnings) = AppRouter::from_pairs(pairs);
    for warning in &warnings {
        zlog_warn!("routing.apps 配置告警：{warning}");
    }
    // 未命中者的默认去向（Go `policy.go` shouldProxy 默认分支）：排除模式=proxy、仅代理=direct。
    let default_decision = match mode {
        zen_core::config::RoutingMode::Allowlist => AppDecision::Direct,
        zen_core::config::RoutingMode::Blocklist => AppDecision::Proxy,
    };
    if router.is_empty() && default_decision == AppDecision::Proxy {
        let source = if apps.is_empty() {
            "default（配置未提供 routing.apps 或为空）"
        } else {
            "config（规则全部非法，详见上方告警）"
        };
        zlog_info!("按应用分流：未启用（生效规则 0 条；来源={source}；无夹紧，配置值原样使用）");
        return None;
    }
    zlog_info!(
        "按应用分流：已启用 {} 条规则，未命中者默认 {}（来源=config proxy.routing.apps；生效值：{}；无夹紧，配置值原样使用）",
        router.len(),
        match default_decision {
            AppDecision::Proxy => "proxy",
            AppDecision::Direct => "direct",
            AppDecision::Block => "block",
        },
        router.describe()
    );
    Some(AppRouting::with_default(router, default_decision))
}

/// 更新检查入口（2026-12-17 起，见 `docs/SELFUPDATE.md`）。
///
/// - `update.manifestUrl` 非空 → 沿用 Go 式 manifest 只读检查（兼容已有配置/测试；不下载）。
/// - `update.manifestUrl` 为空（默认）→ 查 `wlfzsd/ZEN-RS` GitHub Releases 最新正式版；
///   `Automatic` 策略下有新版且 SHA-256 凭据可得时，在 [`crate::selfupdate::check_github_update`]
///   内完成「下载 → 校验 → 暂存到应用数据目录 `updates\<version>\`」；`Prompt` 只报告；`Disabled` 不联网。
/// - **不替换运行中的 exe、不重启**：暂存仅代表“已下载并校验”。
async fn check_update_impl(
    config: &ConfigStore,
) -> zen_core::Result<zen_core::update::UpdateCheck> {
    use zen_core::update::{
        manifest_setting_of, parse_manifest, update_source_of, UpdateCheck, UpdateSource,
        HTTP_TIMEOUT_SECS, MAX_MANIFEST_BYTES,
    };

    let policy = config.update_policy();
    let update_config = config.update_config();
    // 策略门：Disabled = 不检查、不联网（不是“查到空再判”）。
    if matches!(policy, zen_core::config::UpdatePolicy::Disabled) {
        zlog_info!("更新检查已跳过：更新策略=disabled（不检查、不联网）");
        return Ok(UpdateCheck::disabled());
    }
    let setting = manifest_setting_of(&update_config);
    match update_source_of(&update_config) {
        UpdateSource::GitHubRelease => {
            zlog_info!(
                "开始检查更新：来源=github-release（update.manifestUrl 未配置，使用默认源 {}；策略={}，判定基准={}）",
                zen_core::update::GITHUB_REPO,
                match policy {
                    zen_core::config::UpdatePolicy::Automatic => "automatic",
                    zen_core::config::UpdatePolicy::Prompt => "prompt",
                    zen_core::config::UpdatePolicy::Disabled => "disabled",
                },
                setting.compare_with
            );
            let endpoints = crate::selfupdate::UpdateEndpoints::default();
            let opts = crate::selfupdate::UpdateHttpOptions::default();
            Ok(crate::selfupdate::check_github_update(config, &endpoints, &opts).await)
        }
        UpdateSource::Manifest(url) => {
            zlog_info!(
                "开始检查更新：{url}（来源={}，策略={}，判定基准={}；manifest 路径只读检查，不自动下载）",
                setting.source.as_str(),
                match policy {
                    zen_core::config::UpdatePolicy::Automatic => "automatic",
                    zen_core::config::UpdatePolicy::Prompt => "prompt",
                    zen_core::config::UpdatePolicy::Disabled => "disabled",
                },
                setting.compare_with
            );
            let fetcher = HyperFetcher::new()?;
            let body = tokio::time::timeout(
                Duration::from_secs(HTTP_TIMEOUT_SECS),
                fetcher.fetch_update_manifest(&url),
            )
            .await
            .map_err(|_| {
                ZenError::new(
                    ErrorKind::Network,
                    format!("检查更新超时（{HTTP_TIMEOUT_SECS}s）：{url}"),
                )
            })??;
            if body.len() > MAX_MANIFEST_BYTES {
                return Err(ZenError::new(
                    ErrorKind::Invalid,
                    format!(
                        "更新 manifest 过大：{} 字节（上限 {MAX_MANIFEST_BYTES}）",
                        body.len()
                    ),
                ));
            }
            // JSON 解析失败：错误串带 serde 原文（含行/列）与正文片段，由调用方落日志，不吞。
            let release = parse_manifest(&body)?;
            let check = UpdateCheck::evaluate(release, zen_core::update::now_ms());
            if let Some(error) = &check.error {
                // 版本无法比较：保留原文（含当前/清单两段版本串），判失败但不 panic。
                zlog_warn!("更新检查结果异常（原文）：{error}");
            } else {
                zlog_info!("更新检查完成：{}", check.status_text());
            }
            Ok(check)
        }
    }
}

impl PacServer {
    /// 停服务：发关闭信号 + 等任务退出（最多 2s，防止半开连接拖住停止流程）。
    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        // 关闭信号已保证 accept 循环退出；再给 2s 让在途请求收尾。
        if tokio::time::timeout(Duration::from_secs(2), &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
        }
    }
}
impl App {
    /// 加载配置、初始化日志、建 CA、建（空）规则引擎。同步、不创建运行时。
    pub fn new() -> zen_core::Result<Arc<App>> {
        let logs_dir = zen_core::paths::logs_dir()?;
        // 防御: 日志初始化失败不阻塞应用启动（目录权限/磁盘满时仍应能起代理）
        //   依据: Go `internal/app/app.go` 的 logger 初始化失败只告警不退出
        //   移除: 日志模块提供 `init` 的 `Result` 语义并允许 GUI 决定是否终止。
        if let Err(e) = zen_core::log::init(&logs_dir) {
            eprintln!("Zen: 日志初始化失败（继续运行）: {e}");
        }
        // rustls 的进程级 crypto provider：CA（SA4）、MITM 服务端、HTTPS 客户端都要它。
        // 同 `proxy::server::ProxyHandle::start`：显式安装 ring provider（幂等）。
        // provider 实例统一来自 `crate::tls`——ring 后端被 rustls 标 deprecated 的唯一抑制点在那里。
        let _ = crate::tls::ring_provider().as_ref().clone().install_default();

        let config = Arc::new(ConfigStore::load()?);
        // 更新检查生效值自报（规则30 口径，lead 2026-12-09 裁决）：
        // 默认空＝不检查更新、不联网；有值才在启动日志里给出 URL 与来源。
        {
            let setting = zen_core::update::manifest_setting_of(&config.update_config());
            match &setting.manifest_url {
                Some(url) => zlog_info!(
                    "更新检查：update.manifestUrl 生效值=\"{url}\"（来源={}；判定基准={}）",
                    setting.source.as_str(),
                    setting.compare_with
                ),
                None => zlog_info!(
                    "更新检查：update.manifestUrl 生效值=\"\"（来源={}；默认空＝不检查更新、不联网）",
                    setting.source.as_str()
                ),
            }
        }
        // 配置版本迁移（Go `internal/config/migrations.go`，启动时先于自更新/代理）。
        // 首启不迁移；老配置缺 `last_migration` 时从 v0.0.0 起逐条升级。
        let migration_run = config.run_startup_migrations();
        apply_migration_effects(&migration_run.effects);
        if !migration_run.failed.is_empty() {
            zlog_warn!(
                "配置迁移有 {} 条失败（已继续启动，详见日志）",
                migration_run.failed.len()
            );
        }
        // 旧版 `upstream-proxy.txt` 自动导入（Go app.go:139-140：RunMigrations 之后、
        // 代理启动之前，一次性把 exe 同目录的旧配置搬进设置），再按生效值镜像环境变量
        // （Go app.go:108-111 SetUpstreamProvider → SyncUpstreamEnv）。
        import_legacy_upstream_config(&config);
        sync_upstream_env(&config);
        let stats = Arc::new(Stats::new());

        // 启动自愈（2026-12-10 用户实测投诉）：上次进程被强杀（任务管理器结束/崩溃）时，
        // 系统代理可能仍指向已经不存在的端口，表现为「浏览器走 PAC 失败、上网变慢/异常」。
        // 顺序固定（同一实现同时供 `--restore-system` 使用，见 `sysproxy::restore_system_proxy`）：
        // ① 数据目录有快照 → 按快照还原成用户原设置；
        // ② 无快照但 `AutoConfigURL` 是 Zen 形状（127.0.0.1/localhost:<port>/proxy.pac）
        //    且该端口明确无人监听 → 判为 Zen 残留，删 `AutoConfigURL` 并把 `AutoDetect` 置 0；
        // ③ 其它情况（用户自己的 PAC / 端口仍在监听）一律不动。
        // 快照存在却还原失败才告警；本次运行需要接管时会在 `set_system_proxy` 里重新设置。
        match crate::sysproxy::restore_system_proxy() {
            Ok(_) => {}
            Err(e) => zlog_warn!("启动自愈处理系统代理残留失败（继续启动）: {e}"),
        }

        let cache_dir = zen_core::paths::filters_cache_dir()?;
        // 共享单 CA（2026-12-11 用户铁则）：固定 %LocalAppData%\Zen\ca，不随数据目录变化；
        // 共享目录缺 CA 时从旧数据目录拷贝复用，绝不在换目录时重新生成。
        let ca_dir = prepare_shared_ca_dir()?;
        let app = Self::assemble(config, stats, cache_dir, &ca_dir)?;
        zlog_info!("App 初始化完成（日志目录 {:?}）", zen_core::paths::display(&logs_dir));
        Ok(app)
    }

    /// 组装 `App`（`new()` 与单测共用）：CA、上游、空引擎与各共享槽。
    ///
    /// 拆出来的原因（BUG-22 单测）：`new()` 会碰全局配置/日志/系统代理快照，
    /// 测试需要一条只依赖传入临时目录的组装路径；生产仍走 `new()` → 本函数。
    fn assemble(
        config: Arc<ConfigStore>,
        stats: Arc<Stats>,
        filter_cache_dir: PathBuf,
        ca_dir: &std::path::Path,
    ) -> zen_core::Result<Arc<App>> {
        let ca = Arc::new(CertAuthority::load_or_create(ca_dir)?);
        // 按应用分流：配置为空＝不启用（整条链路零开销，行为与未加此功能时一致）。
        let app_routing = build_app_routing_from_config(&config);
        let backend: Arc<dyn zen_filter::RulesBackend> = Arc::new(ZenRulesAdapter {
            inner: Arc::new(zen_rules::NetworkRules::new()),
        });
        let engine = Arc::new(zen_filter::FilterEngine::new(backend));
        // 白名单端口在 App 与过滤器适配器之间共享：服务启动后写端口，适配器读它拼拦截页链接。
        let whitelist_port = Arc::new(AtomicU16::new(0));

        // 上游隧道按「生效值」构造：`ZEN_UPSTREAM_PROXY` 优先于设置（upstreamchain.go:118-126）；
        // 非法值只告警、本次不启用上游（upstreamchain.go:194-198），不阻断启动。
        let (upstream, _resolved) = resolve_upstream_tunnel(&config);

        Ok(Arc::new(App {
            config,
            stats,
            filter: Arc::new(RwLock::new(Arc::new(FilterAdapter {
                engine,
                whitelist_port: whitelist_port.clone(),
            }))),
            refreshing: Arc::new(AtomicBool::new(false)),
            engine_gate: Arc::new(EngineGate::new()),
            filter_cache_dir,
            engine_list_snapshot: Arc::new(parking_lot::Mutex::new(None)),
            list_update: Arc::new(parking_lot::Mutex::new(ListUpdateStatus::Idle)),
            sync: Arc::new(parking_lot::Mutex::new(SubscriptionSyncStatus::default())),
            sync_started: AtomicBool::new(false),
            sync_backoff: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
            ca,
            upstream: RwLock::new(upstream),
            proxy: Mutex::new(None),
            port: AtomicU16::new(0),
            sysproxy_owned: AtomicBool::new(false),
            pac: Mutex::new(None),
            runtime: tokio::runtime::Handle::try_current().ok(),
            update: Arc::new(parking_lot::Mutex::new(None)),
            update_runner: Arc::new(crate::selfupdate::UpdateCheckRunner::new()),
            update_scheduled: Arc::new(AtomicBool::new(false)),
            app_routing,
            whitelist_port,
            whitelist: Mutex::new(None),
            reload_stages: Arc::new(parking_lot::Mutex::new(None)),
            engine_inputs: Arc::new(parking_lot::Mutex::new(None)),
        }))
    }


    /// 装载启用的过滤列表 + 用户规则，启动代理，返回真实监听端口。
    ///
    /// 启动分两段（2026-12-09 实测改判：原实现同步联网下载列表，实测从进程启动到
    /// 端口可连最久 3.5 分钟——列表单次抓取超时 60s × 逐个串行）：
    /// 1. **只用磁盘缓存**建引擎（不联网），立刻让监听可用；
    /// 2. 代理起来后在后台核对订阅（[`App::spawn_subscription_sync`]），内容变化只写进缓存
    ///    文件，**不重建、不热替换当前引擎**（2026-12-16 用户令 m00001）；新规则由下次
    ///    点「启动」时按缓存装载。手动「立即更新订阅／保存并重载」仍走 [`App::reload_rules`]
    ///    热替换，不受此限。
    ///
    /// 缓存缺失/过期时 `ListStore` 本来就会回退到磁盘副本（`list_store.rs:444`），
    /// 所以第一段不会把规则丢光；断网时整机也能在 1 秒内可用。
    pub async fn start(&self) -> zen_core::Result<u16> {
        if let Some(port) = self.port() {
            zlog_debug!("代理已在运行（端口 {port}），重复 start 直接返回");
            return Ok(port);
        }
        let started = Instant::now();
        // 每次启动先重镜像上游环境变量（Go app.go:261-265 StartProxy）：
        // 让"代理停止期间改的上游"在下一次启动时被列表下载/子进程看到。
        sync_upstream_env(&self.config);
        // 2026-12-13（用户令 m00641 ④）：启动时清理「已不在配置里」的旧缓存键。
        // 只移入 `<cache>/.stale/<时间戳>/`（可人工取回），失败只告警不阻断启动。
        {
            let keep_urls: Vec<String> =
                self.config.filter_lists().into_iter().map(|l| l.url).collect();
            match zen_filter::list_store::purge_stale_cache(&self.filter_cache_dir, &keep_urls) {
                Ok((0, _)) => {}
                Ok((n, bytes)) => zen_core::zlog_info!(
                    "过滤缓存清理：移出 {n} 个过期缓存文件（{:.1} MB）→ {}",
                    bytes as f64 / 1048576.0,
                    self.filter_cache_dir.join(".stale").display()
                ),
                Err(e) => zen_core::zlog_warn!(
                    "过滤缓存清理失败（{}）: {e}",
                    self.filter_cache_dir.display()
                ),
            }
        }
        // 竞态修复（docs/RELOAD_RACE_FIX.md）：建引擎前分配装载序号。
        let sequence = self.engine_gate.next_build();
        // 2026-12-18 启停内存：stop() 不清 filter 槽，槽中引擎还在；若配置与磁盘缓存正文
        // 自上次建/装引擎起都没变，重新 build 只会逐字节复现同一棵树，却让过程峰值≈2 棵树
        // 并把 Windows 堆提交推高。复用与 reload_rules 同一指纹判据（reload_can_skip）：
        // 基线 None/指纹读不出/任一项变了 ⇒ 仍走下面的全量重建（fail-safe）。
        let reuse_existing = reload_can_skip(
            self.engine_inputs_baseline().as_ref(),
            &self.engine_inputs_now(),
        );
        let (built_engine, snapshot, inputs) = if reuse_existing {
            zlog_info!(
                "启动：配置与磁盘缓存自上次建引擎起均未变化，跳过重建（沿用当前引擎，规则 {} 条）",
                self.stats.rule_count.load(Ordering::Relaxed)
            );
            (None, None, None)
        } else {
            let outcome = build_engine_impl(
                &self.config,
                &self.stats,
                FetchMode::CacheOnly,
                &self.filter_cache_dir,
                None,
                None,
            )
            .await?;
            let snapshot = outcome.snapshot.clone();
            let inputs = outcome.inputs;
            let engine = outcome
                .engine
                .expect("CacheOnly 构建必定产出引擎（不经过联网预检跳过分支）");
            (Some(engine), snapshot, Some(inputs))
        };
        let port = self.start_with_engine(built_engine, sequence).await?;
        if let Some(inputs) = inputs {
            self.set_engine_list_snapshot(snapshot);
            self.set_engine_inputs(inputs);
        }
        // 让“已用缓存、不等待核对、到期才后台更新”在日志里可见（用户令 m01156）：
        // 到期条数只读各列表的小 meta，不碰正文、不发请求。
        let due = {
            let (hours, _) = subscription_check_interval(&self.config);
            self.sync_due_urls((hours as i64).saturating_mul(3600), now_unix_secs())
                .len()
        };
        zlog_info!(
            "启动：{}（规则 {} 条，用时 {} ms）；后台核对队列 {} 条，静默更新、不等待",
            if reuse_existing {
                "配置与磁盘缓存自上次建引擎起均未变化，跳过重建（沿用当前引擎）"
            } else {
                "使用本地缓存建引擎"
            },
            self.stats.rule_count.load(Ordering::Relaxed),
            started.elapsed().as_millis(),
            due
        );
        self.schedule_update_checks();
        // 2026-12-15（docs/SUB_SYNC.md）：订阅核对由**进程级常驻同步器**负责
        // （[`App::spawn_subscription_sync`]），启动不再触发任何列表联网。
        // 点「启动」只做本地建引擎，命中最快路径。
        Ok(port)
    }

    /// 重解析生效上游并更新共享槽；返回本次生效的隧道（`None`＝本次不启用上游）。
    ///
    /// Go 语义（`upstreamchain.go:188-198`）：每次代理启动调用一次，作用于下一个代理实例；
    /// 非法值只告警、不启用上游，**不回退到设置/旧值**。
    fn refresh_upstream(&self) -> (Option<Arc<dyn UpstreamTunnel>>, ResolvedUpstream) {
        let (tunnel, resolved) = resolve_upstream_tunnel(&self.config);
        let mut guard = self
            .upstream
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let changed = guard.is_some() != tunnel.is_some();
        *guard = tunnel.clone();
        drop(guard);
        if changed {
            zlog_info!(
                "上游代理状态变化：本次代理启动{}",
                if tunnel.is_some() {
                    "启用上游链"
                } else {
                    "直连（无上游）"
                }
            );
        }
        (tunnel, resolved)
    }

    /// 当前是否有生效上游（PAC 脚本与日志用）。
    fn upstream_configured(&self) -> bool {
        self.upstream
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    /// 手动「保存并重载」后的后台联网更新：先热换缓存版，再更新列表并再次热替换。
    ///
    /// 设计约束（BUG-22 要求"先快后全"）：
    /// * 调用方已经用缓存版把引擎装好，这里只负责"更好"的那一版；
    /// * 同一时刻只允许一个联网更新（成功或失败都复位闸门），否则并发下载同一批列表；
    /// * 结果写进 `list_update` 供状态页/toast 显示，UI 线程只读、不等待。
    ///
    /// 2026-12-15（docs/SUB_SYNC.md）：启动/周期触发已删除，唯一调用点是 `reload_rules`；
    /// 常驻节拍由 [`App::spawn_subscription_sync`] 负责，两者共用 `refreshing` 闸门。
    fn spawn_list_update(&self) {
        if self.refreshing.swap(true, Ordering::SeqCst) {
            zlog_info!("列表更新已在进行，本次手动刷新并入后台任务");
            return;
        }
        self.begin_list_update();
        let filter = self.filter.clone();
        let whitelist_port = self.whitelist_port.clone();
        let refreshing = self.refreshing.clone();
        let config = self.config.clone();
        let stats = self.stats.clone();
        let list_update = self.list_update.clone();
        let cache_dir = self.filter_cache_dir.clone();
        let engine_gate = self.engine_gate.clone();
        let engine_list_snapshot = self.engine_list_snapshot.clone();
        let engine_inputs = self.engine_inputs.clone();
        tokio::spawn(async move {
            zlog_info!("后台刷新过滤列表开始（手动保存并重载，不阻塞界面）");
            run_list_update(
                &config,
                &filter,
                &whitelist_port,
                &stats,
                &list_update,
                &cache_dir,
                &engine_gate,
                &engine_list_snapshot,
                &engine_inputs,
            )
            .await;
            refreshing.store(false, Ordering::SeqCst);
        });
    }

    /// 标记一次联网更新已开始（界面上立刻显示"正在更新"，不用等下载完成）。
    fn begin_list_update(&self) {
        *self.list_update.lock() = ListUpdateStatus::Updating;
    }

    /// 把新引擎写进共享槽（热替换；代理经 `SharedFilter` 下一次请求即生效，端口不变）。
    ///
    /// `sequence` 必须由 [`EngineGate::next_build`] 在**建引擎之前**分配：若已有更新的
    /// 构建换槽，本次引擎被丢弃、不覆盖（`installed=false`）。返回值里的 `released`
    /// 必须交给 [`release_deferred`]：95 万规则时释放要几百毫秒，不能压在重载返回前。
    fn apply_engine(&self, engine: Arc<zen_filter::FilterEngine>, sequence: u64) -> InstallOutcome {
        self.engine_gate
            .install(&self.filter, &self.whitelist_port, engine, sequence)
    }

    /// 记录槽内引擎的装载输入指纹（只在真正装进槽之后调用：没装进去时槽里是别的引擎）。
    fn set_engine_inputs(&self, inputs: EngineInputs) {
        *self.engine_inputs.lock() = Some(inputs);
    }

    /// 槽内引擎的装载输入指纹基线（`None`＝与槽内引擎不同源/未知，禁止据此跳过重建）。
    fn engine_inputs_baseline(&self) -> Option<EngineInputs> {
        self.engine_inputs.lock().clone()
    }

    /// 计算"现在这份配置 + 现在这版磁盘缓存"的装载输入指纹（保存后重载的跳过判据）。
    ///
    /// 成本＝读一遍缓存正文算摘要（94 万规模实测 160–420ms），远低于一次全量重建（≈4.3s）。
    fn engine_inputs_now(&self) -> EngineInputs {
        let lists = self.config.filter_lists();
        let rules = self.config.rules();
        let regex_fallback = self.config.regex_fallback();
        EngineInputs {
            config_hash: engine_config_hash(&lists, &rules, regex_fallback),
            snapshot: list_cache_snapshot(&self.config, &self.filter_cache_dir),
        }
    }

    /// 记录"当前已装引擎是从哪一版磁盘缓存建出来的"，供下次后台刷新判定缓存是否变过。
    fn set_engine_list_snapshot(&self, snapshot: Option<Vec<zen_filter::ListCacheDigest>>) {
        *self.engine_list_snapshot.lock() = snapshot;
    }

    /// 当前已装引擎的缓存指纹基线（`None`＝未知，下次刷新必须重建）。
    fn engine_list_snapshot_baseline(&self) -> Option<Vec<zen_filter::ListCacheDigest>> {
        self.engine_list_snapshot.lock().clone()
    }

    /// 停止代理。
    ///
    /// 语义（N-04 修复）：本进程开过系统代理（`sysproxy_owned`）就先还原/清除它，再关代理——
    /// 否则关掉代理后系统仍把流量发给已关闭的端口，整机断网；用户自己开的系统代理不动。
    /// 内部的重启流程（`reload_rules`）走路由 [`App::stop_proxy_only`]，不会误还原。
    pub async fn stop(&self) -> zen_core::Result<()> {
        if self.sysproxy_owned.swap(false, Ordering::SeqCst) {
            match crate::sysproxy::clear_system_proxy() {
                Ok(()) => zlog_info!("代理停止前已还原系统代理设置"),
                // 还原失败不能挡住「停止代理」本身，但必须让人看见（否则用户以为网是自己坏的）。
                Err(e) => zlog_error!("还原系统代理失败（代理仍会停止，请手动检查系统代理）: {e}"),
            }
        }
        self.stop_pac_server().await;
        self.stop_proxy_only().await?;
        self.release_engine_after_stop().await;
        Ok(())
    }

    /// 停止后立即丢弃规则引擎（2026-12-18 用户令 m01582：停止后快速释放用不到的内存）。
    ///
    /// 只换空占位并放掉旧引擎；`engine_inputs` 也清空，下次 `start` 因没有基线必须重建。
    /// 走 `engine_gate.next_build()`＋`apply_engine` 也把序号推进，使停止前在途的旧 build
    /// 即使晚到也会被 `EngineGate::install` 拒绝，不会重新把引擎装回已停止的槽。
    async fn release_engine_after_stop(&self) {
        *self.engine_inputs.lock() = None;
        *self.engine_list_snapshot.lock() = None;
        let sequence = self.engine_gate.next_build();
        let empty = Arc::new(zen_filter::FilterEngine::new(Arc::new(ZenRulesAdapter {
            inner: Arc::new(zen_rules::NetworkRules::new()),
        })));
        let outcome = self.apply_engine(empty, sequence);
        let released = outcome.released;
        // 2026-12-18 用户令 m01582：旧引擎在阻塞线程里 drop 完，再让 Windows 立即修剪工作集；
        // 这是对象释放后的附加防线，不替代上面的 true drop，也不把 Private 保留页当已归还。
        let trim = || {
            drop(released);
            Self::trim_working_set_after_release();
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let _ = handle.spawn_blocking(trim).await;
        } else {
            trim();
        }
    }

    #[cfg(windows)]
    fn trim_working_set_after_release() {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut std::ffi::c_void;
            fn SetProcessWorkingSetSize(h: *mut std::ffi::c_void, min: usize, max: usize) -> i32;
        }
        unsafe {
            SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
        }
    }

    #[cfg(not(windows))]
    fn trim_working_set_after_release() {}

    /// 只停代理监听、不碰系统代理（`reload_rules` 重启时用）。
    async fn stop_proxy_only(&self) -> zen_core::Result<()> {
        let whitelist = {
            let mut guard = self.whitelist.lock().await;
            guard.take()
        };
        self.whitelist_port.store(0, Ordering::Relaxed);
        if let Some(server) = whitelist {
            server.shutdown().await;
        }
        let taken = {
            let mut guard = self.proxy.lock().await;
            guard.take()
        };
        self.port.store(0, Ordering::Relaxed);
        self.stats.set_running(false);
        if let Some(handle) = taken {
            handle.shutdown().await;
            zlog_info!("代理已停止");
        }
        Ok(())
    }

    /// 重建规则引擎；运行中则按当前端口重启代理。
    ///
    /// 顺序修正（N-10）：先建引擎、成功后再停旧代理并启动新的。原实现先 `stop()` 再下载
    /// 列表，重载期间（多个列表 × 单列表 60s 超时，可能几分钟）监听端口消失但系统代理仍指着
    /// 它，全机断网。系统代理的接管状态（`sysproxy_owned`）跨重启保留，不因重载而丢失。
    ///
    /// 2026-12-09 起：引擎走 [`SharedFilter`] 热替换，**不再重启监听**——端口从头到尾不变，
    /// 重载期间没有"端口消失但系统代理还指着它"的窗口，也不打断在途连接。
    pub async fn reload_rules(&self) -> zen_core::Result<()> {
        // BUG-22：重载必须"先快后全"——先用磁盘缓存重建引擎（毫秒级、不联网），
        // 立刻热替换让界面与代理恢复可用；列表联网更新交给后台任务，完成后再次热替换。
        // 原实现同步走网络（多个列表 × 单列表 60s 超时），点一下"保存并重载"要卡近一分钟。
        let started = Instant::now();
        // 竞态修复（docs/RELOAD_RACE_FIX.md）：进入即推进配置代际 + 预分配装载序号，
        // 之后再读配置；后台更新完成时据此判断自己的开工快照是否已过期。
        let generation = self.engine_gate.bump_config();
        let sequence = self.engine_gate.next_build();
        zlog_debug!("配置重载开始：配置代际 {generation}、装载序号 {sequence}");
        // 2026-12-13（用户令 m00641 ④）：顺手清理已不在配置里的旧缓存键。
        // 只移入 `<cache>/.stale/<时间戳>/`，不直接删除；失败只告警，不阻断重载。
        match zen_core::paths::filters_cache_dir() {
            Ok(dir) => {
                let keep_urls: Vec<String> =
                    self.config.filter_lists().into_iter().map(|l| l.url).collect();
                match zen_filter::list_store::purge_stale_cache(&dir, &keep_urls) {
                    Ok((0, _)) => {}
                    Ok((n, bytes)) => zen_core::zlog_info!(
                        "过滤缓存清理：移出 {n} 个过期缓存文件（{:.1} MB）→ {}",
                        bytes as f64 / 1048576.0,
                        dir.join(".stale").display()
                    ),
                    Err(e) => zen_core::zlog_warn!("过滤缓存清理失败（{}）: {e}", dir.display()),
                }
            }
            Err(e) => zen_core::zlog_warn!("取过滤缓存目录失败，跳过清理: {e}"),
        }
        let previous_snapshot = self.engine_list_snapshot_baseline();
        // BUG-25 提速①（2026-12-11）：保存后重载的快速路径。
        // 判据＝"能证明现在建出来的引擎与槽中引擎同源"：配置侧输入（启用列表定义/用户规则/
        // regexFallback）与槽内引擎建成时逐项相同，且磁盘缓存正文指纹（长度+哈希，含 include
        // 子列表）也相同。此时重建只会逐字节复现槽里那一个，直接复用、不再全量重建
        // （94 万规则实测 4.0–4.5s）。任一指纹读不出（None）或没有基线 ⇒ 无法证明未变，
        // 一律退回全量重建（宁可多建一次，也不静默漏更新）。
        let inputs_now = self.engine_inputs_now();
        let unchanged = reload_can_skip(self.engine_inputs_baseline().as_ref(), &inputs_now);
        if unchanged {
            let rules = self.stats.rule_count.load(Ordering::Relaxed);
            zlog_info!(
                "保存后重载：配置与磁盘缓存自上次建引擎起均未变化，跳过重建（沿用当前引擎，规则 {rules} 条）"
            );
            self.log_reload_stages(ReloadStages {
                skipped: true,
                total_ms: started.elapsed().as_millis() as u64,
                ..ReloadStages::default()
            });
            self.spawn_list_update();
            return Ok(());
        }
        let outcome = build_engine_impl(
            &self.config,
            &self.stats,
            FetchMode::CacheOnly,
            &self.filter_cache_dir,
            previous_snapshot.as_deref(),
            None,
        )
        .await?;
        let snapshot = outcome.snapshot.clone();
        let mut stages = outcome.stages;
        let inputs = outcome.inputs;
        let swap_started = Instant::now();
        let installed = self.apply_engine(
            outcome
                .engine
                .expect("CacheOnly 构建必定产出引擎（不经过联网预检跳过分支）"),
            sequence,
        );
        if !installed.installed {
            zlog_warn!(
                "缓存版重载的引擎被更新的构建超越，未换槽（以较新引擎为准，配置代际 {generation}）"
            );
        } else {
            self.set_engine_list_snapshot(snapshot);
            self.set_engine_inputs(inputs);
        }
        release_deferred(installed.released);
        stages.swap_ms = swap_started.elapsed().as_millis() as u64;
        let stats_started = Instant::now();
        let running = self.port().is_some();
        zlog_info!(
            "规则已重新装载（缓存版 {} 条{}；列表联网更新已转入后台）",
            self.stats.rule_count.load(Ordering::Relaxed),
            if running { "，代理运行中" } else { "，代理未运行" }
        );
        stages.stats_ms = stats_started.elapsed().as_millis() as u64;
        stages.total_ms = started.elapsed().as_millis() as u64;
        self.log_reload_stages(stages);
        if started.elapsed() > std::time::Duration::from_secs(2) {
            zlog_warn!(
                "缓存版重建耗时 {} ms（预期 <2s，请检查过滤列表缓存目录与大列表）",
                started.elapsed().as_millis()
            );
        }
        self.spawn_list_update();
        Ok(())
    }

    /// 打一条 `RELOAD_STAGES` 结构化日志、逐列表耗时，并把结果留给探针/界面读。
    fn log_reload_stages(&self, stages: ReloadStages) {
        zlog_info!(
            "RELOAD_STAGES total_ms={} snapshot_ms={} load_ms={} badfilter_ms={} dedup_ms={} compact_ms={} finalize_ms={} swap_ms={} stats_ms={} rules={} lists={} skipped={}",
            stages.total_ms,
            stages.snapshot_ms,
            stages.load_ms,
            stages.badfilter_ms,
            stages.dedup_ms,
            stages.compact_ms,
            stages.finalize_ms,
            stages.swap_ms,
            stages.stats_ms,
            self.stats.rule_count.load(Ordering::Relaxed),
            stages.lists.len(),
            stages.skipped
        );
        for list in &stages.lists {
            zlog_debug!(
                "RELOAD_LIST name={:?} ms={} rules={} exceptions={}",
                list.name,
                list.ms,
                list.rules,
                list.exceptions
            );
        }
        *self.reload_stages.lock() = Some(stages);
    }

    pub fn config(&self) -> &Arc<ConfigStore> {
        &self.config
    }

    pub fn stats(&self) -> &Arc<Stats> {
        &self.stats
    }

    /// 过滤列表联网更新状态（GUI 状态页/toast 用；`Idle`＝无进行中更新）。
    pub fn list_update_status(&self) -> ListUpdateStatus {
        self.list_update.lock().clone()
    }

    /// 订阅核对进度快照（GUI 每 400ms 读一次；不阻塞界面线程）。
    pub fn sync_status(&self) -> SubscriptionSyncStatus {
        self.sync.lock().clone()
    }

    /// 启动常驻订阅同步器（进程启动即可调用，不依赖「点启动」）。
    ///
    /// 节拍与语义（docs/SUB_SYNC.md）：
    /// * 每 [`SYNC_TICK`] 看一次哪些列表到期（`last_checked_at + 间隔`），**到期才联网**；
    /// * 间隔＝`filter.filterUpdateIntervalHours`（**缺省 2 小时**，见
    ///   `zen_core::config::DEFAULT_FILTER_UPDATE_INTERVAL_HOURS`），启动自报生效值与来源；
    /// * 并发 [`SYNC_CONCURRENCY`]（2）；失败按列表指数退避（[`sync_backoff_delay_secs`]）；
    /// * 首轮延迟 [`SYNC_FIRST_DELAY`]：让主窗口与「启动」按钮先就绪，不在启动瞬间抢 IO；
    /// * 不阻塞任何界面操作；**内容变化只写缓存文件，不重建、不热替换引擎**
    ///   （2026-12-16 用户令 m00001）——新规则在下次点「启动」时按缓存装载；
    ///   后台核对与手动「立即更新订阅」共用 `refreshing` 闸门，避免两条写缓存路径并发。
    pub fn spawn_subscription_sync(self: &Arc<Self>) {
        if self.sync_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let (hours, source) = subscription_check_interval(&self.config);
        // 启动自报「生效值＋来源」（规则30 ③）：默认/配置在日志里一眼可见。
        zlog_info!(
            "订阅核对：每 {} 小时检查一次（来源={}；配置项 filter.filterUpdateIntervalHours），后台静默运行、不阻塞启动；列表缓存另有 {} 小时兜底有效期，与本间隔无关",
            hours,
            source,
            zen_filter::list_store::DEFAULT_TTL_SECS / 3600
        );
        let handle = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime.clone());
        let Some(handle) = handle else {
            zlog_warn!("订阅核对器未启动：当前没有 tokio 运行时（点「启动」不受影响）");
            return;
        };
        let app = self.clone();
        handle.spawn(async move {
            tokio::time::sleep(SYNC_FIRST_DELAY).await;
            loop {
                // 每轮重读配置：用户改了间隔不需要重启进程。
                let (hours, _) = subscription_check_interval(&app.config);
                let hours = hours as i64;
                // 2026-12-16 用户令 m00001：后台核对只更新缓存文件，**不重建/不热替换**当前
                // 引擎；新规则留到下次点「启动」时由 `start()` 的 CacheOnly 构建装载。
                let _updated = app.sync_round(hours.saturating_mul(3600)).await;
                tokio::time::sleep(SYNC_TICK).await;
            }
        });
    }

    /// 跑一轮到期核对；返回内容确实变化的条数。
    ///
    /// 与「保存并重载」的手动更新共用 `refreshing` 闸门：抢不到说明另一条路正在联网，
    /// 本轮直接跳过（下一个 [`SYNC_TICK`] 再试），绝不并发写同一批缓存文件。
    async fn sync_round(self: &Arc<Self>, min_interval_secs: i64) -> usize {
        if self.refreshing.swap(true, Ordering::SeqCst) {
            zlog_debug!("订阅核对：已有列表更新在进行，本轮跳过");
            return 0;
        }
        let started = Instant::now();
        let now = now_unix_secs();
        let due = self.sync_due_urls(min_interval_secs, now);
        {
            let mut status = self.sync.lock();
            status.running = true;
            status.due = due.len();
            status.checked = 0;
            status.updated = 0;
            status.failed = 0;
            status.last_round_at = now;
        }
        if due.is_empty() {
            let mut status = self.sync.lock();
            status.running = false;
            status.last_round_ms = started.elapsed().as_millis() as u64;
            self.refreshing.store(false, Ordering::SeqCst);
            return 0;
        }
        let fetcher = match HyperFetcher::new() {
            Ok(fetcher) => Arc::new(fetcher),
            Err(e) => {
                zlog_warn!("订阅核对：构造 HTTP 客户端失败，本轮跳过: {e}");
                let mut status = self.sync.lock();
                status.running = false;
                status.failed = due.len();
                self.refreshing.store(false, Ordering::SeqCst);
                return 0;
            }
        };
        let store = Arc::new(zen_filter::ListStore::new(self.filter_cache_dir.clone()));
        let mut set = tokio::task::JoinSet::new();
        for url in due {
            while set.len() >= SYNC_CONCURRENCY {
                match set.join_next().await {
                    Some(joined) => self.record_sync_outcome(joined, now),
                    None => break,
                }
            }
            let store = store.clone();
            let fetcher = fetcher.clone();
            set.spawn(async move {
                let outcome = store
                    .probe(fetcher.as_ref(), &url, min_interval_secs)
                    .await;
                (url, outcome)
            });
        }
        while let Some(joined) = set.join_next().await {
            self.record_sync_outcome(joined, now);
        }
        let (updated, checked, failed) = {
            let mut status = self.sync.lock();
            status.running = false;
            status.last_round_ms = started.elapsed().as_millis() as u64;
            (status.updated, status.checked, status.failed)
        };
        self.refreshing.store(false, Ordering::SeqCst);
        if checked > 0 {
            zlog_info!(
                "订阅核对：本轮核对 {checked} 条（更新 {updated} 条、失败 {failed} 条，用时 {} ms）{}",
                started.elapsed().as_millis(),
                if updated > 0 {
                    "，内容已写入本地缓存（不热替换，下次点「启动」生效）"
                } else {
                    "，全部沿用本地缓存"
                }
            );
        }
        updated
    }

    /// 到期列表（URL 去重、跳过退避中的和还在间隔内的）；只读元数据，不读正文。
    fn sync_due_urls(&self, min_interval_secs: i64, now: i64) -> Vec<String> {
        let store = zen_filter::ListStore::new(self.filter_cache_dir.clone());
        let backoff = self.sync_backoff.lock();
        let mut seen = std::collections::HashSet::new();
        let mut due = Vec::new();
        for list in self.config.filter_lists() {
            let url = list.url.trim().to_string();
            // 只核对启用中的列表：停用的列表不参与引擎装载，给它联网属纯浪费
            // （用户令 m00001 ③：不要频繁下载订阅）。
            if !list.enabled || url.is_empty() || !seen.insert(url.clone()) {
                continue;
            }
            let checked = store.read_meta(&url).and_then(|m| m.last_checked_at);
            let backoff_until = backoff.get(&url).map(|(_, next_at)| *next_at);
            if sync_due(checked, now, min_interval_secs, backoff_until) {
                due.push(url);
            }
        }
        due
    }

    /// 记账一条核对结果（成功清退避、失败按次数退避，并写进状态页快照）。
    fn record_sync_outcome(
        &self,
        joined: Result<
            (String, zen_core::Result<zen_filter::list_store::ProbeOutcome>),
            tokio::task::JoinError,
        >,
        now: i64,
    ) {
        let (url, outcome) = match joined {
            Ok(pair) => pair,
            Err(e) => {
                let mut status = self.sync.lock();
                status.checked = status.checked.saturating_add(1);
                status.failed = status.failed.saturating_add(1);
                zlog_warn!("订阅核对任务异常结束（不影响其他列表）: {e}");
                return;
            }
        };
        match outcome {
            Ok(zen_filter::list_store::ProbeOutcome::Updated) => {
                self.clear_sync_backoff(&url);
                let mut status = self.sync.lock();
                status.checked = status.checked.saturating_add(1);
                status.updated = status.updated.saturating_add(1);
            }
            Ok(_) => {
                self.clear_sync_backoff(&url);
                let mut status = self.sync.lock();
                status.checked = status.checked.saturating_add(1);
            }
            Err(e) => {
                self.note_sync_failure(&url, now);
                let mut status = self.sync.lock();
                status.checked = status.checked.saturating_add(1);
                status.failed = status.failed.saturating_add(1);
                zlog_warn!("订阅核对失败（{url}）: {e}；沿用本地缓存");
            }
        }
    }

    fn note_sync_failure(&self, url: &str, now: i64) {
        let mut backoff = self.sync_backoff.lock();
        let entry = backoff.entry(url.to_string()).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now.saturating_add(sync_backoff_delay_secs(entry.0));
    }

    fn clear_sync_backoff(&self, url: &str) {
        if self.sync_backoff.lock().remove(url).is_some() {
            zlog_debug!("订阅核对恢复：{url}");
        }
    }

    /// 可热替换的过滤器句柄（诊断/测试用；代理内部也用它，保证读的是同一槽位）。
    pub fn shared_filter(&self) -> Arc<dyn RequestFilter> {
        Arc::new(SharedFilter(self.filter.clone()))
    }

    /// 最近一次「保存并重载」的分段耗时（诊断/探针用；从未重载过＝`None`）。
    ///
    /// 与日志 `RELOAD_STAGES` 同源：探针走它取数，不解析日志文本。
    pub fn last_reload_stages(&self) -> Option<ReloadStages> {
        self.reload_stages.lock().clone()
    }

    /// 单测专用组装：只依赖传入的临时目录，不碰全局配置/日志/系统代理快照。
    ///
    /// 生产路径仍是 [`App::new`] → [`App::assemble`]；单测用它注入缓存目录，
    /// 其余（CA、空引擎、共享槽）与生产一致，测的才是同一条重载链路。
    #[cfg(test)]
    fn new_for_tests(
        config: Arc<ConfigStore>,
        data_dir: &std::path::Path,
    ) -> zen_core::Result<Arc<App>> {
        let stats = Arc::new(Stats::new());
        App::assemble(config, stats, data_dir.join("filters"), &data_dir.join("ca"))
    }

    /// 当前监听端口；未运行为 `None`。
    pub fn port(&self) -> Option<u16> {
        let port = self.port.load(Ordering::Relaxed);
        if port == 0 {
            None
        } else {
            Some(port)
        }
    }

    /// 拦截页"临时放行"服务端口；未运行为 `None`（诊断/测试用）。
    pub fn whitelist_port(&self) -> Option<u16> {
        let port = self.whitelist_port.load(Ordering::Relaxed);
        if port == 0 {
            None
        } else {
            Some(port)
        }
    }

    /// CA 证书 PEM（GUI "安装证书"用）。
    pub fn ca_pem(&self) -> zen_core::Result<String> {
        Ok(self.ca.ca_pem())
    }

    /// 最近一次只读检查更新的结果（未检查/未成功为 `None`；GUI 每帧可安全调用）。
    pub fn update_status(&self) -> Option<zen_core::update::UpdateCheck> {
        self.update.lock().clone()
    }

    /// 手动/启动触发一次更新检查。成功/失败/关闭都会更新 `update_status()`
    /// （策略关闭存 `disabled` 结果；请求/解析/下载/校验失败存错误原文）。
    ///
    /// `Automatic`：有新版且 SHA-256 凭据可得时在返回前完成下载+校验+暂存（`staged.json`）；
    /// `Prompt`：只报告有新版；`Disabled`：不联网。单飞锁 + 60s 短窗合并见
    /// [`crate::selfupdate::coalesce_check`]：与定时检查并发触发时只发一轮请求、只下载一次。
    pub async fn check_for_update(&self) -> zen_core::Result<zen_core::update::UpdateCheck> {
        let auto_download = zen_core::update::should_auto_download(self.config.update_policy());
        crate::selfupdate::coalesce_check(
            &self.update,
            &self.update_runner,
            auto_download,
            || check_update_impl(&self.config),
        )
        .await
    }

    /// 对应 Go `App.IsNoSelfUpdate`（`app.go:463-465`，构建期开关）。
    pub fn is_no_self_update(&self) -> bool {
        zen_core::update::no_self_update()
    }

    /// 按更新策略排期后台检查（Go `RunScheduledUpdateChecks`，`selfupdate.go:98-128`）。
    ///
    /// - 仅 `updatePolicy=automatic` 且未编译禁用自更新时排期（`Prompt` 由 GUI 启动检查负责只读
    ///   报告；`Disabled` 不检查）；**不再要求 `update.manifestUrl` 非空**——默认源为 GitHub Releases。
    /// - 启动后延迟 [`zen_core::update::AUTO_CHECK_INITIAL_DELAY_SECS`] 再查，之后每 6h 一次；
    ///   每轮都重新读配置，策略离开 automatic 后停止并把 `update_scheduled` 复位（允许再次开启时重排）。
    /// - 与 GUI 启动检查共用 `update_runner`（单飞 + 60s 短窗合并）：同时到点也只发一轮请求、只下载一次。
    fn schedule_update_checks(&self) {
        if self.update_scheduled.load(Ordering::SeqCst) {
            return;
        }
        if !zen_core::update::should_auto_check(self.config.update_policy()) {
            zlog_debug!(
                "更新策略不是 automatic，未排期自动检查更新（Prompt 由启动检查只读报告；Disabled 不检查）"
            );
            return;
        }
        if self.update_scheduled.swap(true, Ordering::SeqCst) {
            return;
        }
        let update = self.update.clone();
        let runner = self.update_runner.clone();
        let config = self.config.clone();
        let scheduled = self.update_scheduled.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(
                zen_core::update::AUTO_CHECK_INITIAL_DELAY_SECS,
            ))
            .await;
            loop {
                // 每轮重读配置：策略离开 automatic 后立即停止，不再发任何请求。
                if !zen_core::update::should_auto_check(config.update_policy()) {
                    zlog_info!("更新策略已离开 automatic，自动检查更新停止");
                    scheduled.store(false, Ordering::SeqCst);
                    return;
                }
                let auto_download = zen_core::update::should_auto_download(config.update_policy());
                let cfg_for_check = config.clone();
                let result = crate::selfupdate::coalesce_check(
                    &update,
                    &runner,
                    auto_download,
                    move || async move { check_update_impl(&cfg_for_check).await },
                )
                .await;
                match result {
                    Ok(check) => zlog_debug!("自动检查更新完成：{}", check.status_text()),
                    Err(e) => zlog_warn!("自动检查更新失败（原文，继续运行，稍后重试）：{e}"),
                }
                tokio::time::sleep(Duration::from_secs(zen_core::update::CHECK_INTERVAL_SECS))
                    .await;
            }
        });
    }

    /// 确保自动更新调度器已启动（GUI 设置页开启「自动下载更新」时调用）。
    ///
    /// 仅在策略为 `Automatic` 且尚未排期时创建后台任务；已排期/其它策略为空操作。
    /// 与 `start_with_engine` 里的调用共用 [`Self::schedule_update_checks`] 的 `update_scheduled` 护栏。
    pub fn ensure_update_scheduler(&self) {
        self.schedule_update_checks();
    }

    /// 开/关 Windows 系统代理（按 Go 语义：**PAC 模式**）。
    ///
    /// Go `internal/sysproxy/{manager.go,system_windows.go:22-40}`：
    /// `ProxyEnable=0` + `AutoConfigURL=http://127.0.0.1:<pacPort>/proxy.pac`，
    /// 直连白名单写在 PAC 脚本里（不受 ProxyOverride 的 ~2000 字符限制）。
    pub async fn set_system_proxy(&self, enable: bool) -> zen_core::Result<()> {
        if enable {
            let port = self.port().ok_or_else(|| {
                ZenError::new(ErrorKind::Invalid, "代理未运行，无法设置系统代理")
            })?;
            let bypass = self.config.ignored_hosts();
            // 先停旧 PAC（端口可能因配置变化而不同）。
            self.stop_pac_server().await;
            let pac_port = self.pac_listen_port();
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", pac_port))
                .await
                .map_err(|e| {
                    ZenError::with_source(
                        ErrorKind::Network,
                        format!("PAC 服务绑定 127.0.0.1:{pac_port} 失败"),
                        e,
                    )
                })?;
            let actual = listener
                .local_addr()
                .map_err(|e| {
                    ZenError::with_source(ErrorKind::Network, "读取 PAC 服务端口失败", e)
                })?
                .port();
            // 有上游链时丢弃内嵌敏感主机表（Go `pac.go:44-51`）：被墙主机只能经上游访问，
            // PAC 里写 DIRECT 会让浏览器完全绕过 Zen。
            // 按应用分流规则写进 PAC 头注释；真正的逐进程判定在 PAC 服务端做。
            let app_rules: Vec<crate::approute::AppRule> = self
                .app_routing
                .as_ref()
                .map(|routing| routing.router().rules().to_vec())
                .unwrap_or_default();
            let script = crate::pac::pac_script_full(
                "127.0.0.1",
                port,
                &bypass,
                self.upstream_configured(),
                &app_rules,
            );
            let pac_routing = self.app_routing.clone();
            let (tx, rx) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let served = match pac_routing {
                    Some(routing) => {
                        crate::pac::serve_pac_listener_with_app_routing(listener, script, routing, rx)
                            .await
                    }
                    None => crate::pac::serve_pac_listener(listener, script, rx).await,
                };
                if let Err(e) = served {
                    zlog_warn!("PAC 服务异常退出: {e}");
                }
            });
            let mut guard = self.pac.lock().await;
            *guard = Some(PacServer {
                port: actual,
                shutdown: Some(tx),
                task,
            });
            let url = crate::pac::pac_url(actual);
            crate::sysproxy::set_pac_url(&url)?;
            // 记账：从这一刻起「还原系统代理」是本进程的责任（stop()/退出时执行）。
            self.sysproxy_owned.store(true, Ordering::SeqCst);
            zlog_info!(
                "已设置系统代理（PAC 模式）：{url} → PROXY 127.0.0.1:{port}（直连白名单 {} 项，上游链={}，按应用规则 {} 条）",
                bypass.len(),
                self.upstream_configured(),
                app_rules.len()
            );
        } else {
            let cleared = crate::sysproxy::clear_system_proxy();
            self.stop_pac_server().await;
            cleared?;
            self.sysproxy_owned.store(false, Ordering::SeqCst);
            zlog_info!("已清除系统代理（PAC 服务已停止）");
        }
        Ok(())
    }

    /// 配置里的 PAC 监听端口（`proxy.pacPort`，0 = 系统分配）。
    ///
    /// 规则30：这里**不做任何夹紧**，配置是多少就用多少（只把越界的负值/超范围值
    /// 按 0 处理并显式告警——那属于非法输入，不是下限）。
    fn pac_listen_port(&self) -> u16 {
        let configured = self.config.pac_port();
        if configured < 0 || configured > u16::MAX as i32 {
            zlog_warn!("proxy.pacPort={configured} 超出 0-65535，按 0（系统分配）处理");
            return 0;
        }
        configured as u16
    }

    /// PAC 服务的真实端口（未运行返回 `None`），供 GUI 显示/诊断。
    pub async fn pac_port(&self) -> Option<u16> {
        self.pac.lock().await.as_ref().map(|p| p.port)
    }

    async fn stop_pac_server(&self) {
        let taken = {
            let mut guard = self.pac.lock().await;
            guard.take()
        };
        if let Some(server) = taken {
            let port = server.port;
            server.shutdown().await;
            zlog_info!("PAC 服务已停止（端口 {port}）");
        }
    }

    /// 本进程当前是否接管着系统代理（GUI 用于显示开关状态/退出提示）。
    pub fn system_proxy_owned(&self) -> bool {
        self.sysproxy_owned.load(Ordering::SeqCst)
    }

    /// 用给定引擎启动代理（调用方保证目前未运行）。
    async fn start_with_engine(
        &self,
        engine: Option<Arc<zen_filter::FilterEngine>>,
        sequence: u64,
    ) -> zen_core::Result<u16> {
        // 起始引擎已由调用方建好（`start()` 只给缓存版；`reload_rules` 给联网版）。
        // `engine=None`＝未变输入复用路径，沿用槽中现有引擎（不换槽、不释放）。
        // 代理侧拿到的是 `SharedFilter` 句柄：之后换引擎不再需要重启监听。
        // 每次启动重解析上游（Go：设置/环境变量作用于"下一个代理实例"，
        // `upstreamchain.go:99-112`；非法值本次不启用上游，进程继续）。
        let (upstream, _resolved) = self.refresh_upstream();
        let configured_port = self.config.port();
        let port = if configured_port < 0 {
            return Err(ZenError::new(
                ErrorKind::Config,
                format!("proxy.port 不能为负数: {configured_port}"),
            ));
        } else if configured_port > u16::MAX as i32 {
            return Err(ZenError::new(
                ErrorKind::Config,
                format!("proxy.port 超出 0-65535: {configured_port}"),
            ));
        } else {
            configured_port as u16
        };

        // 当前引擎写进共享槽（`engine=None`＝未变输入复用：槽里就是它，不能再 install 换槽，
        // 也不能 release_deferred 把正在用的同一份引擎释放掉）。
        if let Some(engine) = engine {
            let installed = self.apply_engine(engine, sequence);
            if !installed.installed {
                zlog_info!("启动引擎被更新的构建超越，代理使用槽中较新引擎启动（配置以新引擎为准）");
            }
            release_deferred(installed.released);
        }
        let provider: Arc<dyn RequestFilter> = Arc::new(SharedFilter(self.filter.clone()));

        // 上游连接超时：默认 30s（对齐 Go 常量）；显式配置时原样生效，**不做 max/min 夹紧**。
        // 依据：zen-core ProxyConfig 无超时字段（crates/zen-core/src/config.rs:498-519），本任务
        // 写域限定在 zen-net，故用进程级变量（与 Go `ZEN_CHAIN_IDLE_TIMEOUT` 的逃生阀同构）；
        // 启动自报生效值＋来源（规则30）。
        let default_upstream_connect = Timeouts::default().upstream_connect;
        let (upstream_connect, upstream_connect_source) =
            match std::env::var("ZEN_UPSTREAM_CONNECT_TIMEOUT_SECS") {
                Ok(raw) if !raw.trim().is_empty() => match raw.trim().parse::<f64>() {
                    Ok(secs) if secs.is_finite() && secs > 0.0 => (
                        Duration::from_secs_f64(secs),
                        "config(env ZEN_UPSTREAM_CONNECT_TIMEOUT_SECS)",
                    ),
                    _ => {
                        zlog_warn!(
                            "ZEN_UPSTREAM_CONNECT_TIMEOUT_SECS={raw} 非法（需 >0 的秒数），回退默认 {}ms（来源=default）",
                            default_upstream_connect.as_millis()
                        );
                        (default_upstream_connect, "default")
                    }
                },
                _ => (default_upstream_connect, "default"),
            };
        zlog_info!(
            "上游连接超时生效值={}ms 来源={}（无夹紧：配置填多少走多少；默认 30s 对齐 Go）；回环连接被拒快速失败={}（规则30 自报）",
            upstream_connect.as_millis(),
            upstream_connect_source,
            crate::proxy::fastfail::mode_label()
        );

        // 2026-12-16 用户令（m02490 动态化收尾）：ALPN 首发预检与按域名内存缓存的配置解析
        // 迁入 `proxy::mitm`（`resolve_alpn_preflight_from_env` /
        // `resolve_alpn_cache_limits_from_env`），供启动自报与测试复用；规则30：只做
        // `env ?? default`，不做 max/min 夹紧（配置值严格跟随，含小于默认的小值；
        // TTL=0 / 上限=0 合法＝不缓存），非法值 WARN（带原值）回退默认。
        // 配置通道：`ZEN_ALPN_PREFLIGHT`（0/off/false/no/disable/disabled=关闭）、
        // `ZEN_ALPN_PREFLIGHT_TIMEOUT_MS`（≥0 毫秒；0=关闭）、`ZEN_ALPN_CACHE_TTL_MS`、
        // `ZEN_ALPN_CACHE_MAX_ENTRIES`（兼容别名 `ZEN_ALPN_CACHE_MAX`，同设以主名为准）。
        let alpn_preflight_env = crate::proxy::mitm::resolve_alpn_preflight_from_env();
        let alpn_cache_limits = crate::proxy::mitm::resolve_alpn_cache_limits_from_env();
        let alpn_preflight = alpn_preflight_env.timeout;
        zlog_info!(
            "{}",
            crate::proxy::mitm::alpn_preflight_report_line(&alpn_preflight_env)
        );
        zlog_info!(
            "{}",
            crate::proxy::mitm::alpn_cache_report_line(&alpn_cache_limits)
        );

        // 用户令（2026-12-11，m00948）＋lead 裁决（2026-12-11 22:37）：
        // 默认 false＝按镜像握手协商结果走（None/http1.1→h1，每次记 `event=alpn_no_h2`）；
        // true＝源站未协商出 h2 时回 502 并记 `fallback=denied`，禁止降级。
        // 写进程级默认，新实例在 `ProxyCtx::new` 读取（规则30 ③：自报生效值）。
        let egress_strict_no_downgrade = self.config.egress_strict_no_downgrade();
        crate::proxy::server::h2_egress::set_process_strict_no_downgrade(
            egress_strict_no_downgrade,
        );
        zlog_info!(
            "出站严格禁止降级(egressStrictNoDowngrade) 生效值={egress_strict_no_downgrade}（默认 false；true=源站不协商 h2 时回 502）"
        );

        let options = ProxyOptions {
            port,
            ignored_hosts: self.config.ignored_hosts(),
            ca: Some(Arc::new(CaTls {
                ca: self.ca.clone(),
            })),
            upstream,
            // 缺省对齐 Go 常量；本任务新增的进程级配置见上（不做夹紧）。
            timeouts: Timeouts {
                upstream_connect,
                alpn_preflight,
                ..Timeouts::default()
            },
            filter: provider,
            stats: self.stats.clone(),
            app_routing: self.app_routing.clone(),
        };

        let mut guard = self.proxy.lock().await;
        if let Some(handle) = guard.as_ref() {
            // 并发 start 竞争：先到者赢。
            return Ok(handle.port());
        }
        let handle = ProxyHandle::start(options).await?;
        let actual = handle.port();
        self.port.store(actual, Ordering::Relaxed);
        self.stats.set_running(true);
        zlog_info!(
            "代理启动完成：监听 127.0.0.1:{actual}（配置端口 {configured_port}），规则 {} 条、启用列表 {} 个",
            self.stats.rule_count.load(Ordering::Relaxed),
            self.stats.filter_list_count.load(Ordering::Relaxed)
        );
        *guard = Some(handle);
        // 拦截页的"临时放行"服务：独立 loopback 监听，随代理启停。
        // 失败不阻塞代理启动（只是拦截页的按钮不可用），但必须留下可见日志。
        self.start_whitelist_server().await;
        Ok(actual)
    }

    /// 启动白名单服务（幂等）；失败只告警。
    async fn start_whitelist_server(&self) {
        let mut guard = self.whitelist.lock().await;
        if guard.is_some() {
            return;
        }
        match crate::whitelist::start(self.filter.clone()).await {
            Ok(server) => {
                self.whitelist_port.store(server.port(), Ordering::Relaxed);
                *guard = Some(server);
            }
            Err(e) => {
                zlog_warn!("白名单服务启动失败（拦截页“临时放行”不可用）: {e}");
            }
        }
    }
}

/// 建引擎时列表数据的来源。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FetchMode {
    /// 只用磁盘缓存（不联网）：启动第一段用，保证监听尽快可用。
    CacheOnly,
    /// 允许联网刷新（缓存过期才发请求，走条件请求 + stale 回退）。
    Network,
}

/// 建引擎的结果：引擎 + 抓取失败的列表名。
///
/// 为什么要 `failed_lists`（BUG-22）：`ListStore` 在联网失败时会**回退磁盘副本并返回
/// `Ok`**（`list_store.rs:442-450`），只看 `Result` 会把"部分列表回退旧缓存"误报成
/// 完全成功；后台更新据此决定状态是 `Updated` 还是 `Failed`。不一致的后果是用户以为
/// 列表已更新，实际仍是旧数据（规则不生效且无任何提示）。
struct BuildEngineOutcome {
    /// 新引擎；`None`＝联网预检发现所有启用列表内容都没变化，调用方应沿用当前引擎
    /// （不构建第二套引擎，避免构建期"旧引擎 + 新全量引擎"同时驻留的内存峰值；
    /// 见 docs/MEM_PEAK_FIX.md）。
    engine: Option<Arc<zen_filter::FilterEngine>>,
    failed_lists: Vec<String>,
    /// 本次建引擎所基于的磁盘缓存指纹（`None`＝有列表缓存读不出）。
    ///
    /// 调用方在引擎真正装进槽之后记录它；下一次后台刷新用它判断"磁盘缓存里是否已经
    /// 有当前引擎没装载过的内容"（fail-safe 判据，见 docs/MEM_PEAK_FIX.md）。
    snapshot: Option<Vec<zen_filter::ListCacheDigest>>,
    /// 各阶段耗时（诊断；见 [`ReloadStages`]）。
    stages: ReloadStages,
    /// 本次构建的装载输入指纹（配置哈希 + 缓存的磁盘指纹）：装进槽后记基线，
    /// 保存后重载据此判断"建出来的引擎是否就是当前配置该有的那个"（BUG-25 提速①）。
    inputs: EngineInputs,
}

// ---------------------------------------------------------------------------
// 上游配置（Go `internal/proxy/upstreamchain.go` + `internal/app/app.go` 移植）
// ---------------------------------------------------------------------------

/// 一次代理环境变量镜像动作（纯决策结果，不碰进程环境，便于单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum UpstreamEnvPlan {
    /// 写入环境变量（值＝归一化后的代理 URL）。
    Set { url: String, source: UpstreamSource },
    /// 清除本进程此前设置的环境变量（Go `upstreamEnvOwned` 分支）。
    Clear,
    /// 不动：未配置上游且当前变量不归本进程管（用户/系统原值保留）。
    Leave,
}

/// 决定这次该做什么（Go `SyncUpstreamEnv` 的 switch 三分支，`upstreamchain.go:157-172`）。
fn plan_upstream_env(
    proxy: Option<&UpstreamProxy>,
    source: UpstreamSource,
    owned: bool,
) -> UpstreamEnvPlan {
    match proxy {
        Some(proxy) => UpstreamEnvPlan::Set {
            url: upstream_env_url(proxy),
            source,
        },
        None if owned => UpstreamEnvPlan::Clear,
        None => UpstreamEnvPlan::Leave,
    }
}

/// 把生效上游镜像进 `HTTP_PROXY/HTTPS_PROXY`（Go `upstreamchain.go:143-173`）。
///
/// 调用时机与 Go 相同：App 启动一次（`app.go:108-111` SetUpstreamProvider）＋
/// 每次代理启动一次（`app.go:261-265` StartProxy），让"代理停止期间改的上游"
/// 被下一次启动的列表下载/子进程看到。
fn sync_upstream_env(config: &ConfigStore) -> UpstreamEnvPlan {
    let resolved = config.resolve_upstream();
    sync_upstream_env_with(&resolved, &UPSTREAM_ENV_NAMES, &UPSTREAM_ENV_OWNED)
}

/// [`sync_upstream_env`] 的可注入实现（变量名与归属标记由调用方给，单测不碰真实环境）。
fn sync_upstream_env_with(
    resolved: &ResolvedUpstream,
    names: &[&str],
    owned: &AtomicBool,
) -> UpstreamEnvPlan {
    let parsed = resolve_upstream_proxy(resolved);
    let plan = plan_upstream_env(
        parsed.as_ref(),
        resolved.source,
        owned.load(Ordering::SeqCst),
    );
    match &plan {
        UpstreamEnvPlan::Set { url, source } => {
            for name in names {
                std::env::set_var(name, url);
            }
            owned.store(true, Ordering::SeqCst);
            zlog_info!(
                "已把上游代理镜像进进程环境变量 HTTP_PROXY/HTTPS_PROXY={url}（来源={}）",
                source.as_str()
            );
        }
        UpstreamEnvPlan::Clear => {
            for name in names {
                std::env::remove_var(name);
            }
            owned.store(false, Ordering::SeqCst);
            zlog_info!(
                "上游代理已停用：已清除本进程设置的 HTTP_PROXY/HTTPS_PROXY（Go 同款：用户原值不恢复）"
            );
        }
        UpstreamEnvPlan::Leave => {
            zlog_debug!("未配置上游：HTTP_PROXY/HTTPS_PROXY 保持用户/系统原值")
        }
    }
    plan
}

/// 解析生效上游；非法值只告警（**不回退**），供隧道与环境变量两条路径共用。
fn resolve_upstream_proxy(resolved: &ResolvedUpstream) -> Option<UpstreamProxy> {
    let raw = resolved.value.as_deref()?;
    match UpstreamProxy::from_url(raw) {
        Ok(proxy) => Some(proxy),
        Err(e) => {
            zlog_warn!(
                "上游代理：忽略非法值 {:?}（来源={}）: {e}",
                redact_upstream(raw),
                resolved.source.as_str()
            );
            None
        }
    }
}

/// 与 [`resolve_upstream_proxy`] 相同，但把 `upstream.tls.*` 一起装上。
///
/// `from_url_with_tls` 会在装配点打一次「上游 TLS 生效值/来源」（insecure 必 WARN），
/// 所以隧道路径走这里、环境变量路径仍走无 TLS 的 [`resolve_upstream_proxy`]（不打两次日志）。
fn resolve_upstream_proxy_with_tls(
    resolved: &ResolvedUpstream,
    tls: UpstreamTlsOptions,
) -> Option<UpstreamProxy> {
    let raw = resolved.value.as_deref()?;
    match UpstreamProxy::from_url_with_tls(raw, tls) {
        Ok(proxy) => Some(proxy),
        Err(e) => {
            zlog_warn!(
                "上游代理：忽略非法值 {:?}（来源={}）: {e}",
                redact_upstream(raw),
                resolved.source.as_str()
            );
            None
        }
    }
}

/// `upstream.tls.*` 生效值 → zen-net 的 TLS 选项。
fn upstream_tls_options(config: &ConfigStore) -> UpstreamTlsOptions {
    let (ca_file, insecure, source) = config.upstream().tls_effective();
    UpstreamTlsOptions {
        ca_file,
        insecure,
        source,
    }
}

/// 解析生效上游并构造隧道（Go `applyUpstreamChain`，`upstreamchain.go:188-198`）。
///
/// 每次代理启动都调用（[`App::refresh_upstream`]）；非法值只告警并返回 `None`，
/// 不阻断启动——与 Go 一致。
fn resolve_upstream_tunnel(
    config: &ConfigStore,
) -> (Option<Arc<dyn UpstreamTunnel>>, ResolvedUpstream) {
    let resolved = config.resolve_upstream();
    let Some(proxy) = resolve_upstream_proxy_with_tls(&resolved, upstream_tls_options(config)) else {
        if resolved.value.is_none() {
            zlog_info!("上游代理：未配置（来源=default；出站全部直连）");
        }
        return (None, resolved);
    };
    // 启动自报「生效值＋来源」：只打 scheme://host:port，凭据不进日志。
    zlog_info!(
        "上游代理：生效值={}://{}（来源={}）",
        upstream_scheme(proxy.kind),
        upstream_host_port(&proxy),
        resolved.source.as_str()
    );
    let listen_port = u16::try_from(config.port()).unwrap_or(0);
    if let Some(reason) = zen_core::netcheck::self_loop_reason(&proxy.host, proxy.port, listen_port) {
        zlog_error!(
            "上游代理配置指向本程序自身：{reason}；已启用运行期兜底（该上游的请求将直接返回 502，不递归转发）"
        );
    }
    (
        Some(Arc::new(UpstreamAdapter::with_listen_port(proxy, listen_port))
            as Arc<dyn UpstreamTunnel>),
        resolved,
    )
}

fn upstream_scheme(kind: UpstreamKind) -> &'static str {
    match kind {
        UpstreamKind::Http => "http",
        UpstreamKind::Https => "https",
        UpstreamKind::Socks5 => "socks5",
    }
}

/// `host:port` 形式的 authority，IPv6 只加一层括号。
///
/// `upstream.rs` 的 `UpstreamProxy::authority()` 只看 `host.contains(':')` 就加括号，
/// 而 `url` crate 的 `host_str()` 对 IPv6 已经返回带括号的 `"[::1]"`——解析出来的
/// proxy 会拼成 `[[::1]]:8080`。这里先去掉已有括号再按需加回（upstream.rs 只读，故在调用侧收敛）。
fn upstream_host_port(proxy: &UpstreamProxy) -> String {
    let host = proxy.host.trim_start_matches('[').trim_end_matches(']');
    if host.contains(':') {
        format!("[{host}]:{}", proxy.port)
    } else {
        format!("{host}:{}", proxy.port)
    }
}

/// 归一化后写进环境变量的代理 URL（Go `u.String()`：补默认端口、无尾斜杠）。
fn upstream_env_url(proxy: &UpstreamProxy) -> String {
    let mut url = format!(
        "{}://{}",
        upstream_scheme(proxy.kind),
        upstream_host_port(proxy)
    );
    if let Some((user, password)) = &proxy.auth {
        // 凭据按 URL 规则百分号编码（与 Go `url.URL.String()` 一致）。
        if let Ok(mut parsed) = Url::parse(&url) {
            let _ = parsed.set_username(user);
            let _ = parsed.set_password(Some(password));
            url = parsed.to_string();
        }
    }
    let mut url = url.trim_end_matches('/').to_string();
    // `url` crate 会省略 scheme 默认端口（https 443 / http 80 重新序列化后消失），
    // 而 Go 的 `u.String()` 总是打印显式端口（newURL 用 JoinHostPort 拼 Host）——补回。
    let port_suffix = format!(":{}", proxy.port);
    if !url.ends_with(&port_suffix) {
        url.push_str(&port_suffix);
    }
    url
}

/// 日志脱敏：`scheme://user:pass@host` → `scheme://***@host`（Go 会把原值打进日志；
/// 这里只改日志、不改行为）。
fn redact_upstream(raw: &str) -> String {
    match (raw.find("://"), raw.rfind('@')) {
        (Some(scheme_end), Some(at)) if at > scheme_end => {
            format!("{}://***@{}", &raw[..scheme_end], &raw[at + 1..])
        }
        _ => raw.to_string(),
    }
}

/// 导入旧版 `upstream-proxy.txt`（Go `App.importLegacyUpstreamConfig`，`app.go:164-199`）。
///
/// 目录＝当前可执行文件所在目录（Go：`os.Executable()` 的 `filepath.Dir`）。
fn import_legacy_upstream_config(config: &ConfigStore) {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            zlog_warn!("读取可执行文件路径失败，跳过旧上游配置导入: {e}");
            return;
        }
    };
    let Some(dir) = exe.parent() else {
        zlog_warn!(
            "可执行文件没有父目录，跳过旧上游配置导入: {}",
            exe.display()
        );
        return;
    };
    match config.import_legacy_upstream_file(dir) {
        LegacyUpstreamImport::NotFound => {
            zlog_debug!("旧上游配置 upstream-proxy.txt 不存在（无需导入）")
        }
        LegacyUpstreamImport::Empty => zlog_warn!(
            "旧上游配置 {} 内容为空，未导入（文件保留）",
            dir.join("upstream-proxy.txt").display()
        ),
        LegacyUpstreamImport::SettingsWin => zlog_info!(
            "检测到旧 upstream-proxy.txt，但设置里已有启用的上游：按设置优先，不导入、不改名"
        ),
        LegacyUpstreamImport::Failed { reason } => {
            zlog_warn!("导入旧上游配置失败（继续启动，下次启动再试）: {reason}")
        }
        LegacyUpstreamImport::Imported {
            value,
            renamed,
            rename_error,
        } => {
            zlog_info!(
                "已把旧 upstream-proxy.txt 导入设置（{}）",
                redact_upstream(&value)
            );
            match (renamed, rename_error) {
                (true, _) => zlog_info!("旧上游配置已改名为 upstream-proxy.txt.migrated"),
                (false, Some(e)) => {
                    zlog_warn!("旧上游配置改名失败（下次启动可能重复导入）: {e}")
                }
                (false, None) => {}
            }
        }
    }
}

/// 一次列表联网更新（只由「保存并重载」触发；调用方持有 `refreshing` 闸门）。
///
/// 竞态修复（docs/RELOAD_RACE_FIX.md）：开工时记下配置代际与装载序号；如果更新期间
/// 用户改配置并触发重载（代际前进），本次用旧配置快照构建的引擎**不得上槽**，
/// 改为按当前配置 + 刚落盘的磁盘缓存重建——新列表内容不丢，用户开关最终生效。
async fn run_list_update(
    config: &Arc<ConfigStore>,
    filter: &SharedFilterSlot,
    whitelist_port: &Arc<AtomicU16>,
    stats: &Arc<Stats>,
    list_update: &Arc<parking_lot::Mutex<ListUpdateStatus>>,
    cache_dir: &std::path::Path,
    engine_gate: &Arc<EngineGate>,
    engine_list_snapshot: &Arc<parking_lot::Mutex<Option<Vec<zen_filter::ListCacheDigest>>>>,
    engine_inputs: &Arc<parking_lot::Mutex<Option<EngineInputs>>>,
) {
    // 唯一触发点是用户手动「保存并重载」，失败值得弹提示（后台核对失败只落日志）。
    let toast = true;
    let started_generation = engine_gate.config_generation();
    let mut sequence = engine_gate.next_build();
    let previous_snapshot = engine_list_snapshot.lock().clone();
    let mut outcome = match build_engine_impl(
        config,
        stats,
        FetchMode::Network,
        cache_dir,
        previous_snapshot.as_deref(),
        None,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            let message = format!("{e}");
            *list_update.lock() = ListUpdateStatus::Failed {
                message: message.clone(),
                toast,
            };
            zlog_warn!("后台刷新过滤列表失败（继续用缓存规则）：{e}");
            return;
        }
    };
    // 内存峰值修复（docs/MEM_PEAK_FIX.md）：内容未变化时 build_engine_impl 不建引擎
    // （返回 `engine: None`）。这里不换槽、不重建，直接报"已是最新"——旧引擎始终在服务，
    // 既没有双引擎峰值，也没有规则空窗。
    let Some(engine) = outcome.engine.take() else {
        let rules = stats.rule_count.load(Ordering::Relaxed);
        *list_update.lock() = ListUpdateStatus::Updated { rules };
        zlog_info!(
            "列表更新完成：内容未变化（规则 {rules} 条、启用列表 {} 个），沿用当前引擎，无需热替换",
            stats.filter_list_count.load(Ordering::Relaxed)
        );
        return;
    };
    // 部分失败计数取自联网那一版（重建版只读缓存，失败列表不代表下载失败）。
    let failed = outcome.failed_lists.len();
    let mut snapshot = outcome.snapshot.clone();
    let mut inputs = outcome.inputs.clone();
    let engine = if engine_gate.config_generation() != started_generation {
        zlog_warn!(
            "后台列表更新完成：配置代际已从 {started_generation} 前进到 {}（更新期间用户改了配置并重载）→ 丢弃旧配置快照构建的引擎，改用当前配置 + 磁盘缓存重建（新列表已落缓存）",
            engine_gate.config_generation()
        );
        let reconcile_sequence = engine_gate.next_build();
        match build_engine_impl(config, stats, FetchMode::CacheOnly, cache_dir, None, None).await {
            Ok(rebuilt) => {
                sequence = reconcile_sequence;
                snapshot = rebuilt.snapshot.clone();
                inputs = rebuilt.inputs.clone();
                rebuilt
                    .engine
                    .expect("CacheOnly 构建必定产出引擎（不经过联网预检跳过分支）")
            }
            Err(e) => {
                let message = format!("{e}");
        *list_update.lock() = ListUpdateStatus::Failed { message, toast };
                zlog_warn!(
                    "后台列表更新完成但按当前配置重建失败（新列表已落缓存，待下次重载生效）：{e}"
                );
                return;
            }
        }
    } else {
        engine
    };
    let installed = engine_gate.install(filter, whitelist_port, engine, sequence);
    if !installed.installed {
        zlog_warn!(
            "列表更新完成，但已有更新的引擎在槽（装载序号被较新构建超越），本次不覆盖；配置与用户操作以较新引擎为准"
        );
    } else {
        // 只有真正装进槽才记录指纹基线：没装进去时槽里是别的（更新的）引擎，
        // 它的基线由那次构建自己的调用方记录，这里覆盖会记错对象。
        *engine_list_snapshot.lock() = snapshot;
        *engine_inputs.lock() = Some(inputs);
    }
    release_deferred(installed.released);
    let rules = stats.rule_count.load(Ordering::Relaxed);
    if failed == 0 {
        *list_update.lock() = ListUpdateStatus::Updated { rules };
        zlog_info!(
            "列表更新完成，规则已刷新（{rules} 条，启用列表 {} 个已热替换，无需重启代理）",
            stats.filter_list_count.load(Ordering::Relaxed)
        );
    } else {
        let message = format!(
            "{failed} 个列表下载失败（其余列表已更新；失败列表沿用本地缓存，无缓存则本次未装载）"
        );
        zlog_warn!(
            "后台刷新过滤列表失败（部分列表）：{message}；规则 {rules} 条、启用列表 {} 个",
            stats.filter_list_count.load(Ordering::Relaxed)
        );
        *list_update.lock() = ListUpdateStatus::Failed { message, toast };
    }
    zlog_info!(
        "后台刷新完成：规则 {} 条、启用列表 {} 个（热替换，无需重启代理）",
        stats.rule_count.load(Ordering::Relaxed),
        stats.filter_list_count.load(Ordering::Relaxed)
    );
}

/// 联网刷新前的磁盘缓存预检结果（内存峰值修复，docs/MEM_PEAK_FIX.md）。
struct CacheRefreshOutcome {
    /// 是否有列表内容相对磁盘缓存发生变化（true ⇒ 必须重建引擎）。
    changed: bool,
    /// 预检时抓取失败且无缓存可回退的列表名（调用方据此报"部分列表失败"）。
    failed_lists: Vec<String>,
    /// 预检过的启用列表数（日志用）。
    checked_lists: usize,
}

/// 只刷新过滤列表的磁盘缓存，并判断内容是否变化；**不建引擎**（内存峰值修复）。
///
/// 背景：原 `run_list_update` 每次后台刷新都无条件整树重建，而旧引擎在整个构建期间
/// 仍被 `App.filter` 共享槽持有 ⇒ 两代引擎同时驻留，95 万条规则时工作集峰值≈2 倍
/// （实测 834MB→1517MB）。实测第二次装载的逐列表规则数与首次完全相同，说明这次
/// 重建是纯冗余。这里按 Go 上游语义（`filterupdate.go:47-65`：周期刷新只写磁盘缓存、
/// 不动 live 引擎）先刷缓存再比对；全部未变化时调用方跳过重建与换槽——不换槽也就
/// 不存在规则空窗。
///
/// 保守策略（宁可多重建一次，也不漏更新）：
/// - 抓取/读缓存失败 ⇒ `changed = true`（无法证明内容未变）；
/// - 根文本含 `!#include` ⇒ `changed = true`（子列表只在重建路径抓取，只比根文本不够）。
async fn refresh_list_caches(
    config: &Arc<ConfigStore>,
    fetcher: &dyn zen_filter::ListFetcher,
    store: &zen_filter::ListStore,
) -> CacheRefreshOutcome {
    let lists = config.filter_lists();
    let mut changed = false;
    let mut checked_lists = 0usize;
    let mut failed_lists: Vec<String> = Vec::new();
    for list in lists.iter().filter(|l| l.enabled) {
        if list.url.trim().is_empty() {
            continue;
        }
        checked_lists += 1;
        // 用 zen-filter 的同一套 include 遍历探测（`add_list_url` 用什么来源，这里就
        // 探什么来源）：只比根文本会漏掉 `!#include` 子列表的更新。
        match zen_filter::list_sources_changed(store, fetcher, &list.url).await {
            Ok(source_changed) => {
                if source_changed {
                    changed = true;
                    zlog_info!(
                        "过滤列表 {:?} 内容已变化（含 !#include 子列表），需要重建规则引擎",
                        list.name
                    );
                }
            }
            Err(e) => {
                // 防御: 抓取失败且无缓存时无法证明内容未变，按"需要重建"处理，
                //       让重建路径复现原有的失败语义（failed_lists）。
                // | 依据: crates/zen-filter/src/list_store.rs:442-453（无缓存可回退才返回 Err）
                // | 移除: 预检能保证与重建路径拿到同一份列表结果之后
                failed_lists.push(list.name.clone());
                changed = true;
                zlog_warn!(
                    "过滤列表 {:?} 预检失败（无法证明内容未变，按需要重建处理；继续检查其余列表）: {e}",
                    list.name
                );
            }
        }
    }
    CacheRefreshOutcome {
        changed,
        failed_lists,
        checked_lists,
    }
}

/// 汇总所有启用列表（含 `!#include` 子列表）当前磁盘缓存指纹（内容长度 + 内容哈希）。
///
/// 用途见 [`App::engine_list_snapshot`]：建引擎后记基线、下次刷新比一次。
/// 读不出的正文由 list_cache_digests 记缺失标记（len=u64::MAX/hash=0）；只有空 URL/include
/// 过深等仍返回 `None`＝"无法证明未变"，调用方必须按"需要重建"处理。
fn list_cache_snapshot(
    config: &Arc<ConfigStore>,
    cache_dir: &std::path::Path,
) -> Option<Vec<zen_filter::ListCacheDigest>> {
    let store = zen_filter::ListStore::new(cache_dir.to_path_buf());
    let mut snapshot: Vec<zen_filter::ListCacheDigest> = Vec::new();
    for list in config.filter_lists().iter().filter(|l| l.enabled) {
        if list.url.trim().is_empty() {
            continue;
        }
        match zen_filter::list_cache_digests(&store, &list.url) {
            Ok(mut digests) => snapshot.append(&mut digests),
            Err(e) => {
                // 防御: 空 URL/include 过深等仍无法形成可比对指纹，必须按需要重建处理；
                //       返回 None 让调用方走重建分支（宁可多建一次，也不静默漏更新）。
                // | 依据: crates/zen-filter/src/engine.rs:1238-1261（空 URL/include 过深返回 Err）
                // | 移除: 超深 include 分支的内容也能纳入指纹之后
                zen_core::zlog_debug!(
                    "过滤列表缓存指纹不可得（{:?}，按需要重建处理）: {e}",
                    list.name
                );
                return None;
            }
        }
    }
    // 同一 URL 可能出现在多个列表配置里（include 去重也可能重复），排序去重让比较稳定。
    snapshot.sort_by(|a, b| a.url.cmp(&b.url));
    snapshot.dedup_by(|a, b| a.url == b.url);
    Some(snapshot)
}

/// 建引擎"配置侧"输入的摘要（BUG-25 提速①的判据之一，2026-12-11）。
///
/// 为什么只有这几项：建引擎实际只吃三样东西——
/// * `add_list_url(url, name, trusted)`：启用列表的 URL/名称/信任标记，且**顺序**决定
///   同一规则归谁（去重保留先装载者），所以按配置顺序摘要、不排序；
/// * `add_list_text(user_rules)`：用户规则；
/// * `Rule::parse` 期读 `filter.regexFallback`（crates/zen-rules/src/rule.rs:239）：
///   影响正则兜底标记，进而影响规则集合。
/// 其余配置项（端口/PAC/忽略主机/界面主题等）不参与建引擎，改它们不该触发重建。
fn engine_config_hash(
    lists: &[zen_core::config::FilterList],
    user_rules: &[String],
    regex_fallback: bool,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let mut enabled = 0u64;
    for list in lists.iter().filter(|l| l.enabled) {
        list.url.hash(&mut hasher);
        list.name.hash(&mut hasher);
        list.trusted.hash(&mut hasher);
        enabled += 1;
    }
    enabled.hash(&mut hasher);
    user_rules.hash(&mut hasher);
    regex_fallback.hash(&mut hasher);
    hasher.finish()
}

/// 建引擎的实现（不持 `&self`，好让后台任务独立持有依赖）。
///
/// `cache_dir` 由调用方传入：生产＝`zen_core::paths::filters_cache_dir()`，
/// 单测＝临时目录（否则测试会读写真实缓存，也无法断言"缓存路径不联网"）。
async fn build_engine_impl(
    config: &Arc<ConfigStore>,
    stats: &Arc<Stats>,
    mode: FetchMode,
    cache_dir: &std::path::Path,
    previous_snapshot: Option<&[zen_filter::ListCacheDigest]>,
    precomputed_snapshot: Option<Option<Vec<zen_filter::ListCacheDigest>>>,
) -> zen_core::Result<BuildEngineOutcome> {
    let started = Instant::now();
    let mut stages = ReloadStages::default();
    // 配置只读这一次：输入摘要与真正装载用的是同一份，避免"摘要算的是 A、装的是 B"。
    let lists = config.filter_lists();
    let user_rules = config.rules();
    let config_hash = engine_config_hash(&lists, &user_rules, config.regex_fallback());
    let store = zen_filter::ListStore::new(cache_dir.to_path_buf());
    // CacheOnly 用一个"必定失败"的 fetcher：ListStore 在抓取失败时会回退到磁盘副本
    // （`list_store.rs:444` serving stale cache copy），于是规则照样装得进来。
    let fetcher: Box<dyn zen_filter::ListFetcher> = match mode {
        FetchMode::Network => Box::new(HyperFetcher::new()?),
        FetchMode::CacheOnly => Box::new(NoNetworkFetcher),
    };
    let fetcher: &dyn zen_filter::ListFetcher = fetcher.as_ref();

    // 内存峰值修复（docs/MEM_PEAK_FIX.md）：联网刷新先只刷磁盘缓存，然后**两条判据一起**
    // 决定要不要重建：
    // 1) `refresh.changed`：本次下载是否带来与刷新前缓存不同的正文（正常更新的快速判据）；
    // 2) 刷新后的**缓存指纹** vs **建引擎时记录的指纹**：能发现"缓存里已经有当前引擎没
    //    装载过的内容"（另一写入方只写缓存不换引擎、上次建引擎时该列表缺失、缓存被外部
    //    改写等）。只比第 1 条会漏掉这类更新（2026-12-10 实测：预检会误判"未变化"并跳过
    //    重建，真实列表更新被静默丢弃）。
    // 两条都不成立才跳过重建；任一条"无法证明未变"（指纹读不出/没有基线）⇒ 一律重建。
    let refresh = if mode == FetchMode::Network {
        Some(refresh_list_caches(config, fetcher, &store).await)
    } else {
        None
    };
    // 指纹取在刷新之后：它代表"新引擎将要装载的那一版缓存"。
    // 调用方已经算过时直接复用（保存后重载要先比指纹才知道要不要重建）：129MB 不必再读一遍，
    // 也保证"决定跳过/重建的指纹"与"记给下次用的基线"是同一份。
    let snapshot = match precomputed_snapshot {
        Some(precomputed) => precomputed,
        None => {
            let snapshot_started = Instant::now();
            let computed = list_cache_snapshot(config, cache_dir);
            stages.snapshot_ms = snapshot_started.elapsed().as_millis() as u64;
            computed
        }
    };
    if let Some(refresh) = &refresh {
        let unchanged_by_snapshot = match (previous_snapshot, snapshot.as_ref()) {
            (Some(previous), Some(current)) => previous == current.as_slice(),
            // 防御: 没有基线或指纹读不出＝无法证明"引擎装载的内容没变"，按需要重建处理
            //       （宁可多建一次，也不静默漏更新）。
            // | 依据: crates/zen-filter/src/engine.rs:854-907（正文读不出即 Err）
            // | 移除: 每次建引擎都能可靠记录指纹（缓存元数据带完整内容校验）之后
            _ => false,
        };
        if !refresh.changed && unchanged_by_snapshot {
            zlog_info!(
                "过滤列表预检完成：{} 个启用列表未发现变化（本地/回环列表已强制拉取比对；远程列表在缓存有效期内沿用磁盘缓存、未重新下载，缓存过期后才会联网复查），跳过规则重建（沿用当前引擎，避免新旧两套引擎并存的内存峰值）",
                refresh.checked_lists
            );
            return Ok(BuildEngineOutcome {
                engine: None,
                failed_lists: refresh.failed_lists.clone(),
                snapshot: snapshot.clone(),
                stages: ReloadStages {
                    skipped: true,
                    total_ms: started.elapsed().as_millis() as u64,
                    snapshot_ms: stages.snapshot_ms,
                    ..ReloadStages::default()
                },
                inputs: EngineInputs {
                    config_hash,
                    snapshot,
                },
            });
        }
        if !refresh.changed {
            zlog_info!(
                "过滤列表磁盘缓存自上次建引擎后已变化（指纹不一致），需要重建规则引擎（宁可多建一次，也不静默漏更新）"
            );
        }
    }

    let net_rules = Arc::new(zen_rules::NetworkRules::new());
    let backend: Arc<dyn zen_filter::RulesBackend> = Arc::new(ZenRulesAdapter {
        inner: net_rules.clone(),
    });
    let engine = zen_filter::FilterEngine::new(backend);

    let mut loaded_lists = 0usize;
    let mut failed_lists: Vec<String> = Vec::new();
    let load_started = Instant::now();
    for list in lists.iter().filter(|l| l.enabled) {
        if list.url.trim().is_empty() {
            zlog_warn!("过滤列表 {:?} 已启用但 URL 为空，跳过", list.name);
            continue;
        }
        let list_started = Instant::now();
        match engine
            .add_list_url(&store, fetcher, &list.url, &list.name, list.trusted)
            .await
        {
            Ok(counts) => {
                loaded_lists += 1;
                stages.lists.push(ReloadListStage {
                    name: list.name.clone(),
                    ms: list_started.elapsed().as_millis() as u64,
                    rules: counts.rules as u64,
                    exceptions: counts.exceptions as u64,
                });
                zlog_info!(
                    "过滤列表 {:?} 装载完成：规则 {}、例外 {}、跳过 {}、元素隐藏 {}、解析失败 {}",
                    list.name,
                    counts.rules,
                    counts.exceptions,
                    counts.skipped,
                    counts.cosmetic,
                    counts.parse_error_count
                );
            }
            Err(e) => {
                // 不中断：单个列表失败不应让整个代理起不来（Go 同款：log Outcome 后继续）。
                failed_lists.push(list.name.clone());
                zlog_warn!("过滤列表 {:?} 装载失败（继续装载其余列表）: {e}", list.name);
            }
        }
    }

    if !user_rules.is_empty() {
        let text = user_rules.join("\n");
        let counts = engine.add_list_text(&text, "My rules", true);
        zlog_info!(
            "用户规则装载完成：规则 {}、例外 {}、解析失败 {}",
            counts.rules,
            counts.exceptions,
            counts.parse_error_count
        );
    }
    // 装载段总耗时＝逐列表 + 用户规则（含读缓存/解析/入库/正则编译）。
    stages.load_ms = load_started.elapsed().as_millis() as u64;

    let backend_ref = engine.backend().clone();
    let badfilter_started = Instant::now();
    let badfilters = backend_ref.apply_badfilters();
    stages.badfilter_ms = badfilter_started.elapsed().as_millis() as u64;
    let dedup_started = Instant::now();
    let deduped = backend_ref.dedup();
    stages.dedup_ms = dedup_started.elapsed().as_millis() as u64;
    let compact_started = Instant::now();
    backend_ref.compact();
    stages.compact_ms = compact_started.elapsed().as_millis() as u64;
    let finalize_started = Instant::now();
    engine.finalize();
    stages.finalize_ms = finalize_started.elapsed().as_millis() as u64;
    if badfilters > 0 || deduped > 0 {
        zlog_info!("规则整理完成：$badfilter 禁用 {badfilters} 条、覆盖去重删除 {deduped} 条");
    }

    let stats_started = Instant::now();
    stats
        .rule_count
        .store(backend_ref.rule_count() as u64, Ordering::Relaxed);
    stats
        .filter_list_count
        .store(loaded_lists as u64, Ordering::Relaxed);
    stats
        .rules_load_ms
        .store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
    stages.stats_ms = stats_started.elapsed().as_millis() as u64;
    // 等价性对拍用的内容指纹：只在诊断开关打开时算（95 万条排序+哈希约 0.3s）。
    if std::env::var_os("ZEN_RELOAD_DIAG_HASH").is_some() {
        use std::hash::{Hash, Hasher};
        let mut texts = net_rules.all_rule_texts();
        texts.sort_unstable();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        for text in &texts {
            text.hash(&mut hasher);
        }
        stages.rules_hash = hasher.finish();
        stages.rule_texts = texts.len() as u64;
    }
    stages.total_ms = started.elapsed().as_millis() as u64;
    let inputs = EngineInputs {
        config_hash,
        snapshot: snapshot.clone(),
    };
    Ok(BuildEngineOutcome {
        engine: Some(Arc::new(engine)),
        failed_lists,
        snapshot,
        stages,
        inputs,
    })
}

/// 启动第一段用的 fetcher：一律失败 ⇒ `ListStore` 走磁盘副本（不联网）。
struct NoNetworkFetcher;

impl zen_filter::ListFetcher for NoNetworkFetcher {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            Err(zen_core::ZenError::new(
                zen_core::error::ErrorKind::Network,
                format!("启动阶段不联网（使用磁盘缓存）: {url}"),
            ))
        })
    }
}



/// 证书能力适配：`cert::CertAuthority` → `proxy::TlsTerminator`。
struct CaTls {
    ca: Arc<CertAuthority>,
}

impl TlsTerminator for CaTls {
    fn server_config(&self) -> Arc<rustls::ServerConfig> {
        self.ca.server_config()
    }

    fn ca_pem(&self) -> String {
        self.ca.ca_pem()
    }
}

/// 上游代理适配：`proxy::upstream::UpstreamProxy` → `proxy::UpstreamTunnel`。
///
/// 公开给探针（`zen-plus-rs/测试临时/.../probe`）直接复用：探针必须走**同一条**生产
/// 转发路径，自带替身会掩盖生产链路的语义分叉（审计 P2 就是这么漏掉的）。
pub struct UpstreamAdapter {
    inner: UpstreamProxy,
    /// 本程序监听端口（配置期保存已拦自指；这里覆盖手改 config.json / 旧配置的运行期兜底）。
    /// 0＝端口未知，不做自指判断。
    listen_port: u16,
    /// 「上游主机是否本机地址」的初始化解析结果：None＝解析失败/未知（记 WARN，不拦也不拒）。
    host_local: Option<bool>,
}

impl UpstreamAdapter {
    pub fn new(inner: UpstreamProxy) -> Self {
        let host_local = Some(zen_core::netcheck::host_is_local(&inner.host));
        Self {
            inner,
            listen_port: 0,
            host_local,
        }
    }

    /// 生产装配点用：带上本程序监听端口，启用自指兜底。
    ///
    /// 主机名解析在**初始化时做一次**（请求热路径只读 `host_local`，不做 DNS）；
    /// 解析失败＝未知：记 WARN 说明本次未做自指判断，请求照常走既有上游逻辑。
    pub fn with_listen_port(inner: UpstreamProxy, listen_port: u16) -> Self {
        let host = inner.host.clone();
        let host_local = zen_core::netcheck::resolve_host_local(&host);
        if host_local.is_none() {
            zlog_warn!(
                "上游代理主机无法解析：host={host}；本次运行未做自指判断（请求照常走既有上游逻辑，不静默拦截）"
            );
        }
        Self {
            inner,
            listen_port,
            host_local,
        }
    }

    /// 上游 host:port 指向本程序监听地址时的可读原因（运行期兜底，规则18）。
    ///
    /// 防御: 手改 config.json / 旧配置可绕过保存期校验，递归会耗尽连接 | 依据: crates/zen-core/src/config.rs:1053 的保存期拦截只在写入点生效 | 移除: 配置来源全部受控（只读/签名）后
    pub fn loop_guard_reason(&self) -> Option<String> {
        zen_core::netcheck::self_loop_reason_with(
            &self.inner.host,
            self.inner.port,
            self.listen_port,
            self.host_local,
        )
        .map(|reason| {
            format!("{reason}；这是运行期兜底（根因拦截在保存/应用配置时），已直接拒绝，避免递归转发")
        })
    }
}

impl UpstreamTunnel for UpstreamAdapter {
    fn connect_tunnel<'a>(
        &'a self,
        target_host: &'a str,
        target_port: u16,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<BoxedStream>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(reason) = self.loop_guard_reason() {
                zlog_error!("上游代理自指兜底：{reason}（目标 {target_host}:{target_port}）");
                return Err(ZenError::new(ErrorKind::Network, reason));
            }
            let stream: UpstreamStream = self.inner.connect_tunnel(target_host, target_port).await?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }

    /// 透传 [`crate::proxy::upstream::UpstreamProxy::should_bypass`]（skipChain）：
    /// 生产路径走的是本适配器，漏掉这层转发就会让回环目标仍被送上上游。
    fn should_bypass(&self, target_host: &str, target_port: u16) -> bool {
        crate::proxy::UpstreamTunnel::should_bypass(&self.inner, target_host, target_port)
    }

    /// 透传明文 forward（P2）：生产链路只有经过这一层才会走 absolute-form 转发，
    /// 漏掉它就等于把明文 http 重新压回 CONNECT 隧道（SOCKS5 上游照旧返回 `None`）。
    fn plain_forward<'a>(
        &'a self,
    ) -> Pin<
        Box<
            dyn Future<Output = zen_core::Result<Option<crate::proxy::PlainForward>>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            if let Some(reason) = self.loop_guard_reason() {
                zlog_error!("上游代理自指兜底（明文转发）：{reason}");
                return Err(ZenError::new(ErrorKind::Network, reason));
            }
            crate::proxy::UpstreamTunnel::plain_forward(&self.inner).await
        })
    }
}

#[cfg(test)]
mod loop_guard_tests {
    use super::*;

    /// 用生产构造点同样的装配方式建适配器（注入宿主监听端口）。
    fn adapter(host: &str, port: u16, listen_port: u16) -> UpstreamAdapter {
        let proxy =
            UpstreamProxy::from_url(&format!("http://{host}:{port}")).expect("proxy url 合法");
        UpstreamAdapter::with_listen_port(proxy, listen_port)
    }

    #[test]
    fn upstream_adapter_flags_self_loop() {
        // 本机回环 + 监听端口相同 → 必须识别，且原因含 host:port 与“兜底”字样
        let reason = adapter("127.0.0.1", 17970, 17970)
            .loop_guard_reason()
            .expect("自指上游必须被识别");
        assert!(reason.contains("127.0.0.1:17970"), "{reason}");
        assert!(reason.contains("运行期兜底"), "{reason}");
        // localhost 与 IPv6 回环同样识别
        assert!(adapter("localhost", 17970, 17970)
            .loop_guard_reason()
            .is_some());
        assert!(adapter("[::1]", 17970, 17970).loop_guard_reason().is_some());
        // 端口不同（本机其它代理服务）→ 不是自指
        assert!(adapter("127.0.0.1", 1080, 17970)
            .loop_guard_reason()
            .is_none());
        // 外部主机 → 不是自指
        assert!(adapter("example.com", 17970, 17970)
            .loop_guard_reason()
            .is_none());
        // 监听端口未知（0）→ 不做判断
        assert!(adapter("127.0.0.1", 17970, 0)
            .loop_guard_reason()
            .is_none());
    }

    #[test]
    fn upstream_adapter_hostname_classes() {
        // ① localhost
        assert!(adapter("localhost", 17970, 17970)
            .loop_guard_reason()
            .is_some());
        // ② 本机名（初始化时解析；解析到本机 IPv6 链路本地地址也算本机）
        let name = std::env::var("COMPUTERNAME").unwrap_or_default();
        if !name.is_empty() {
            assert!(
                adapter(&name, 17970, 17970).loop_guard_reason().is_some(),
                "本机名 {name} 必须判自指（这次修复的核心缺口）"
            );
        }
        // ③ 本机 IPv6 字面量
        assert!(adapter("[::1]", 17970, 17970).loop_guard_reason().is_some());
        // ④ 外部域名：不得判自指
        assert!(adapter("example.com", 17970, 17970)
            .loop_guard_reason()
            .is_none());
        // ⑤ 解析失败：未知，不拦也不拒（WARN 已在初始化处写）
        let missing = format!("zen-no-such-host-{}.invalid", std::process::id());
        assert!(
            adapter(&missing, 17970, 17970)
                .loop_guard_reason()
                .is_none(),
            "解析失败按未知处理：不得静默拦截"
        );
    }
}

/// 过滤器适配：`zen_filter::FilterEngine` → `proxy::RequestFilter`。
struct FilterAdapter {
    engine: Arc<zen_filter::FilterEngine>,
    /// 拦截页"临时放行"服务端口（0＝服务未运行）。
    whitelist_port: Arc<AtomicU16>,
}

/// 可热替换的过滤器句柄：代理持有它，`App` 换引擎时只改共享槽。
///
/// 为什么需要（启动到底要不要重启代理）：规则刷新/后台联网刷新完成后如果必须重启监听，
/// 端口会短暂消失——系统代理仍指着它，那一瞬间全机断网（N-10 的事故形态）。
/// 读锁开销是每次请求一次 `RwLock::read`，相对规则匹配可以忽略。
#[derive(Clone)]
struct SharedFilter(Arc<RwLock<Arc<dyn RequestFilter>>>);

impl SharedFilter {
    fn current(&self) -> Arc<dyn RequestFilter> {
        self.0
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl RequestFilter for SharedFilter {
    fn handle_request(&self, req: &mut ReqInfo) -> FilterDecision {
        self.current().handle_request(req)
    }

    fn handle_response(&self, req: &ReqInfo, res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        self.current().handle_response(req, res)
    }

    fn may_modify_response(&self, req: &ReqInfo) -> bool {
        self.current().may_modify_response(req)
    }

    fn may_modify_document_body(&self, req: &ReqInfo, is_html: bool) -> bool {
        self.current().may_modify_document_body(req, is_html)
    }

    fn asset(
        &self,
        host: &str,
        path: &str,
        exemption: zen_core::exemption::Exemption,
    ) -> Option<Vec<u8>> {
        self.current().asset(host, path, exemption)
    }
}

impl RequestFilter for FilterAdapter {
    fn handle_request(&self, req: &mut ReqInfo) -> FilterDecision {
        let return_to = req.full_url();
        let outcome = self.engine.handle_request(req);
        if !outcome.is_hit() {
            return FilterDecision::none();
        }
        let action = if outcome.block.is_some() {
            FilterAction::Block
        } else if outcome.redirect.is_some() {
            FilterAction::Redirect
        } else {
            FilterAction::Modify
        };
        let first_rule = outcome.rules.first().cloned();
        FilterDecision {
            action: Some(action),
            rules: outcome.rules,
            redirect: outcome.redirect,
            block: outcome.block.map(|mut block| {
                // 拦截页把"临时放行"链接留成占位符（zen-filter 渲染时不知道运行时端口）；
                // 这里按当前白名单服务端口替换成真实 URL（Go blockpage.html 用 JS 拼同一 URL）。
                if let Some(rule) = &first_rule {
                    let marker = zen_filter::engine::ALLOW_URL_PLACEHOLDER;
                    if block
                        .body
                        .windows(marker.len())
                        .any(|w| w == marker.as_bytes())
                    {
                        let url = if self.whitelist_port.load(Ordering::Relaxed) == 0 {
                            // 服务没起来：链接置空，避免把用户送到一个不存在的端口。
                            "#".to_string()
                        } else {
                            allow_url(
                                self.whitelist_port.load(Ordering::Relaxed),
                                rule,
                                &return_to,
                            )
                        };
                        let html = String::from_utf8_lossy(&block.body).replace(marker, &url);
                        block.body = html.into_bytes();
                    }
                }
                BlockPage {
                    status: block.status,
                    body: block.body,
                    content_type: block.content_type,
                    headers: block.headers,
                }
            }),
            // 只有"改写"类命中才需要重建出站请求；拦截/重定向直接写回响应。
            modified: action == FilterAction::Modify,
        }
    }

    fn handle_response(&self, req: &ReqInfo, res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        self.engine.handle_response(req, res)
    }

    fn may_modify_response(&self, req: &ReqInfo) -> bool {
        self.engine.may_modify_response(req)
    }

    fn may_modify_document_body(&self, req: &ReqInfo, is_html: bool) -> bool {
        // 2026-12-15 用户令：S-B5 T2/C1——文档导航是否可能被正文/注入改动（保守上界）。
        self.engine.may_modify_document_body(req, is_html)
    }

    fn asset(
        &self,
        host: &str,
        path: &str,
        exemption: zen_core::exemption::Exemption,
    ) -> Option<Vec<u8>> {
        self.engine.asset(host, path, exemption)
    }

    fn allow_rule(&self, raw: &str) -> std::result::Result<bool, String> {
        let rule = format!("@@{}", raw.trim());
        self.engine
            .backend()
            .parse_rule(&rule, Some("Allowlist"))
            .map_err(|e| e.message)
    }
}

/// 拼拦截页的"临时放行"URL（与 Go `blockpage.html:33-39` 的 query 形状一致）。
fn allow_url(port: u16, rule: &str, return_to: &str) -> String {
    fn enc(s: &str) -> String {
        url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
    }
    format!(
        "http://127.0.0.1:{port}/allow-rule?rule={}&returnTo={}",
        enc(rule),
        enc(return_to)
    )
}

/// `zen_rules::NetworkRules` → `zen_filter::RulesBackend` 适配器。
///
/// 与 `zen-filter/src/rules_backend.rs:108-171` 的 `ZenRulesBackend` 等价；放这里是因为
/// `zen-filter` 默认构建不启用 `real-rules` feature（见本文件头部说明）。
struct ZenRulesAdapter {
    inner: Arc<zen_rules::NetworkRules>,
}

impl zen_filter::RulesBackend for ZenRulesAdapter {
    fn parse_rule(
        &self,
        raw: &str,
        filter_name: Option<&str>,
    ) -> Result<bool, zen_filter::RulesBackendError> {
        self.inner
            .parse_rule(raw, filter_name)
            .map_err(|e| zen_filter::RulesBackendError {
                raw: e.raw.clone(),
                message: e.message.clone(),
            })
    }

    /// 批量装载入口（2026-12-13 装载并行，`docs/LOAD_PARALLEL_IMPL.md`）。
    ///
    /// 不覆写时 trait 默认实现会逐条调 `parse_rule`，库层的并行解析完全用不上；
    /// 这里直接转发 `NetworkRules::parse_rules_batch`（按块并行纯解析、按输入序提交），
    /// 与 `zen-filter` 的 `ZenRulesBackend` 走**同一个**库函数，语义与逐条等价。
    // 回退：删掉下面这个方法即可退回 trait 默认的逐条路径（或设 `ZEN_FILTER_BATCH=0`
    // 让引擎侧退回逐行）。依据: crates/zen-filter/src/rules_backend.rs:78-87
    // | 移除: 库层批量路径在真实大配置上稳定后（判据见该文档 §6）。
    fn parse_rules_batch(
        &self,
        lines: &[&str],
        filter_name: Option<&str>,
    ) -> Vec<Result<bool, zen_filter::RulesBackendError>> {
        self.inner
            .parse_rules_batch(lines, filter_name)
            .into_iter()
            .map(|r| {
                r.map_err(|e| zen_filter::RulesBackendError {
                    raw: e.raw.clone(),
                    message: e.message.clone(),
                })
            })
            .collect()
    }

    fn modify_req(&self, req: &mut ReqInfo) -> zen_filter::ApplyReqOutcome {
        let result = self.inner.modify_req(req);
        zen_filter::ApplyReqOutcome {
            applied: result
                .applied
                .iter()
                .map(|rule| rule.raw().to_string())
                .collect(),
            should_block: result.should_block,
            redirect_url: result.redirect_url,
        }
    }

    fn modify_res(&self, req: &ReqInfo, res: &mut ResInfo) -> zen_core::Result<Vec<String>> {
        let rules = self.inner.modify_res(req, res)?;
        Ok(rules.iter().map(|rule| rule.raw().to_string()).collect())
    }

    /// 响应体改写探测必须转发到真实引擎——否则走 trait 默认 `false`，代理永远不会
    /// 为 `$jsonprune`/`$replace` 类规则缓冲非文档正文（e2e 实测：规则装上了但不剪）。
    /// 依据: crates/zen-filter/src/rules_backend.rs 的 `may_modify_response` 默认实现
    /// | 移除: rules_backend 的默认值改成非 false 语义时。
    fn may_modify_response(&self, req: &ReqInfo) -> bool {
        self.inner.may_modify_response(req)
    }

    fn compact(&self) {
        self.inner.compact();
    }

    fn apply_badfilters(&self) -> usize {
        self.inner.apply_badfilters()
    }

    fn dedup(&self) -> usize {
        self.inner.dedup()
    }

    fn rule_count(&self) -> usize {
        self.inner.rule_count()
    }
}

/// 过滤列表抓取器：hyper 1 手写 GET（不依赖未启用的 hyper-util client 封装）。
struct HyperFetcher {
    tls: Arc<rustls::ClientConfig>,
}

impl HyperFetcher {
    fn new() -> zen_core::Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        for err in native.errors {
            zlog_warn!("读取系统根证书失败一项（列表抓取）: {err}");
        }
        let mut cfg = crate::tls::client_config_builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls: Arc::new(cfg),
        })
    }

    async fn fetch_inner(&self, raw_url: &str) -> zen_core::Result<Vec<u8>> {
        Ok(self
            .fetch_response(raw_url, &zen_filter::list_store::CacheValidators::default())
            .await?
            .bytes)
    }

    /// 更新清单专用 GET：复用同一 TLS 配置与重定向上限，错误文案按“更新清单”标注
    /// （避免用户看到“过滤列表 HTTP 状态”这种错位日志）。总超时由调用方控制。
    async fn fetch_update_manifest(&self, raw_url: &str) -> zen_core::Result<Vec<u8>> {
        let mut current = Url::parse(raw_url).map_err(|e| {
            ZenError::with_source(
                ErrorKind::Fetch,
                format!("更新清单 URL 非法：{raw_url}"),
                e,
            )
        })?;
        for _redirect in 0..=MAX_LIST_REDIRECTS {
            match current.scheme() {
                "http" | "https" => {}
                other => {
                    return Err(ZenError::new(
                        ErrorKind::Fetch,
                        format!("更新清单只支持 http/https，得到 {other}"),
                    ))
                }
            }
            let (status, headers, body) = self
                .request_once(
                    &current,
                    Method::GET,
                    &zen_filter::list_store::CacheValidators::default(),
                    true,
                )
                .await?;
            if status.is_redirection() {
                if let Some(location) = headers.get(LOCATION).and_then(|v| v.to_str().ok()) {
                    let next = current.join(location).map_err(|e| {
                        ZenError::with_source(
                            ErrorKind::Fetch,
                            format!("更新清单重定向目标非法（{location}）"),
                            e,
                        )
                    })?;
                    zlog_debug!("更新清单 {current} → {next}（HTTP {}）", status.as_u16());
                    current = next;
                    continue;
                }
            }
            if !status.is_success() {
                return Err(ZenError::new(
                    ErrorKind::Fetch,
                    format!("更新清单 HTTP 状态 {}（{current}）", status.as_u16()),
                ));
            }
            return Ok(body);
        }
        Err(ZenError::new(
            ErrorKind::Fetch,
            format!("更新清单重定向超过 {MAX_LIST_REDIRECTS} 次：{raw_url}"),
        ))
    }

    /// 条件请求实现（Go: `filterliststore.go:396-452`）：把缓存验证器翻译成
    /// `If-None-Match` / `If-Modified-Since`；200 返回正文＋新验证器，
    /// 304 返回 `not_modified = true` 且正文为空（正文由 ListStore 用缓存副本补）。
    async fn fetch_response(
        &self,
        raw_url: &str,
        validators: &zen_filter::list_store::CacheValidators,
    ) -> zen_core::Result<zen_filter::list_store::FetchResponse> {
        let mut current = Url::parse(raw_url)
            .map_err(|e| ZenError::with_source(ErrorKind::Fetch, "过滤列表 URL 非法", e))?;
        for _redirect in 0..=MAX_LIST_REDIRECTS {
            match current.scheme() {
                "http" | "https" => {}
                other => {
                    return Err(ZenError::new(
                        ErrorKind::Fetch,
                        format!("过滤列表只支持 http/https，得到 {other}"),
                    ))
                }
            }
            let (status, headers, body) = tokio::time::timeout(
                LIST_FETCH_TIMEOUT,
                self.request_once(&current, Method::GET, validators, true),
            )
            .await
            .map_err(|_| {
                ZenError::new(
                    ErrorKind::Fetch,
                    format!("抓取过滤列表超时（{}s）: {current}", LIST_FETCH_TIMEOUT.as_secs()),
                )
            })??;

            // 304 必须在重定向分支之前判定：`StatusCode::is_redirection()` 对 3xx 一律为真
            // （含 304），若先走重定向分支会因为没有 Location 落到「HTTP 状态 304」错误。
            if status == StatusCode::NOT_MODIFIED {
                // 304 只在请求确实带了验证器时才可信；ListStore 会再校验一次
                // （Go: `filterliststore.go:436-440`）。
                return Ok(zen_filter::list_store::FetchResponse {
                    bytes: Vec::new(),
                    etag: header_string(&headers, ETAG),
                    last_modified: header_string(&headers, LAST_MODIFIED),
                    not_modified: true,
                });
            }
            if status.is_redirection() {
                if let Some(location) = headers.get(LOCATION).and_then(|v| v.to_str().ok()) {
                    let next = current.join(location).map_err(|e| {
                        ZenError::with_source(
                            ErrorKind::Fetch,
                            format!("过滤列表重定向目标非法（{location}）"),
                            e,
                        )
                    })?;
                    zlog_debug!("过滤列表 {current} → {next}（HTTP {}）", status.as_u16());
                    current = next;
                    continue;
                }
            }
            if !status.is_success() {
                return Err(ZenError::new(
                    ErrorKind::Fetch,
                    format!("过滤列表 HTTP 状态 {}", status.as_u16()),
                ));
            }
            if body.len() > zen_filter::MAX_LIST_BYTES {
                return Err(ZenError::new(
                    ErrorKind::Fetch,
                    format!(
                        "过滤列表过大：{} 字节（上限 {}）",
                        body.len(),
                        zen_filter::MAX_LIST_BYTES
                    ),
                ));
            }
            return Ok(zen_filter::list_store::FetchResponse {
                bytes: body,
                etag: header_string(&headers, ETAG),
                last_modified: header_string(&headers, LAST_MODIFIED),
                not_modified: false,
            });
        }
        Err(ZenError::new(
            ErrorKind::Fetch,
            format!("过滤列表重定向超过 {MAX_LIST_REDIRECTS} 次"),
        ))
    }

    /// HEAD 探针（docs/SUB_SYNC.md）：拿 ETag/Last-Modified/Content-Length，不下载正文。
    ///
    /// 返回 `Ok(None)` = 服务端不支持 HEAD（400/403/405/501 或 3xx 无 Location）或
    /// 无法给出有用信息；调用方据此退化为一次全量 GET（仍然靠哈希避免写盘）。
    /// 网络错误 / 超时 / 5xx 直接 `Err`：这种失败不该再补发一个大请求。
    async fn probe_meta_impl(
        &self,
        raw_url: &str,
    ) -> zen_core::Result<Option<zen_filter::list_store::RemoteMeta>> {
        let mut current = Url::parse(raw_url)
            .map_err(|e| ZenError::with_source(ErrorKind::Fetch, "过滤列表 URL 非法", e))?;
        for _redirect in 0..=MAX_LIST_REDIRECTS {
            match current.scheme() {
                "http" | "https" => {}
                other => {
                    return Err(ZenError::new(
                        ErrorKind::Fetch,
                        format!("过滤列表只支持 http/https，得到 {other}"),
                    ))
                }
            }
            let (status, headers, _body) = tokio::time::timeout(
                LIST_FETCH_TIMEOUT,
                self.request_once(
                    &current,
                    Method::HEAD,
                    &zen_filter::list_store::CacheValidators::default(),
                    false,
                ),
            )
            .await
            .map_err(|_| {
                ZenError::new(
                    ErrorKind::Fetch,
                    format!("探测过滤列表超时（{}s）: {current}", LIST_FETCH_TIMEOUT.as_secs()),
                )
            })??;

            if status.is_redirection() {
                if let Some(location) = headers.get(LOCATION).and_then(|v| v.to_str().ok()) {
                    if let Ok(next) = current.join(location) {
                        current = next;
                        continue;
                    }
                }
                return Ok(None);
            }
            // 明确不支持 HEAD 的常见状态：交给全量 GET（GET 会走重定向与正文校验）。
            if matches!(status.as_u16(), 400 | 403 | 405 | 501) {
                return Ok(None);
            }
            if !status.is_success() {
                return Err(ZenError::new(
                    ErrorKind::Fetch,
                    format!("过滤列表 HEAD HTTP 状态 {}", status.as_u16()),
                ));
            }
            let content_length = header_string(&headers, http::header::CONTENT_LENGTH)
                .and_then(|v| v.trim().parse::<u64>().ok());
            return Ok(Some(zen_filter::list_store::RemoteMeta {
                etag: header_string(&headers, ETAG),
                last_modified: header_string(&headers, LAST_MODIFIED),
                content_length,
            }));
        }
        Ok(None)
    }

    /// 发一次请求；`read_body=false` 时只取状态与响应头（HEAD 探针，不读正文）。
    async fn request_once(
        &self,
        url: &Url,
        method: Method,
        validators: &zen_filter::list_store::CacheValidators,
        read_body: bool,
    ) -> zen_core::Result<(StatusCode, HeaderMap, Vec<u8>)> {
        let host = url
            .host_str()
            .ok_or_else(|| ZenError::new(ErrorKind::Fetch, "过滤列表 URL 缺少主机名"))?
            .to_string();
        let secure = url.scheme() == "https";
        let port = url.port_or_known_default().ok_or_else(|| {
            ZenError::new(ErrorKind::Fetch, format!("过滤列表 URL 端口无法推导: {url}"))
        })?;
        let path_and_query = {
            let mut out = String::new();
            out.push_str(if url.path().is_empty() { "/" } else { url.path() });
            if let Some(query) = url.query() {
                out.push('?');
                out.push_str(query);
            }
            out
        };

        let raw_stream = TcpStream::connect((connect::host_for_dial(&host), port))
            .await
            .map_err(|e| {
                ZenError::with_source(
                    ErrorKind::Fetch,
                    format!("连接过滤列表主机 {host}:{port} 失败"),
                    e,
                )
            })?;
        let stream: BoxedStream = if secure {
            let connector = tokio_rustls::TlsConnector::from(self.tls.clone());
            let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|e| ZenError::new(ErrorKind::Fetch, format!("非法 TLS 服务器名 {host}: {e}")))?;
            Box::new(
                connector
                    .connect(server_name, Box::new(raw_stream) as BoxedStream)
                    .await
                    .map_err(|e| {
                        ZenError::with_source(
                            ErrorKind::Fetch,
                            format!("过滤列表 TLS 握手 {host} 失败"),
                            e,
                        )
                    })?,
            )
        } else {
            Box::new(raw_stream)
        };

        let default_port = if secure { 443 } else { 80 };
        let authority = connect::format_authority(&host, port, default_port);
        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .version(Version::HTTP_11)
            .header(HOST, authority)
            .header(USER_AGENT, format!("Zen/{} (rust; filter list fetcher)", env!("CARGO_PKG_VERSION")))
            .header("Accept", "text/plain, */*")
            // 不引入 gzip 依赖：Go 的列表服务端会按 Accept-Encoding 压缩，这里要求原始体。
            .header("Accept-Encoding", "identity")
            .header(CONNECTION, "close");
        // 条件请求头（Go: `filterliststore.go:416-417`）：只有缓存里存过验证器才带。
        // 304 的可信性最终由 ListStore 判定（它知道本次请求是否真的带了验证器）。
        if let Some(etag) = validators.etag.as_deref() {
            builder = builder.header(IF_NONE_MATCH, etag);
        }
        if let Some(last_modified) = validators.last_modified.as_deref() {
            builder = builder.header(IF_MODIFIED_SINCE, last_modified);
        }
        let request = builder
            .body(Full::new(Bytes::new()).map_err(|e: std::convert::Infallible| -> BoxErr { match e {} }).boxed())
            .map_err(|e| {
                ZenError::with_source(ErrorKind::Fetch, "构造过滤列表请求失败", e)
            })?;

        let io = TokioIo::new(stream);
        let (mut sender, connection) = hyper::client::conn::http1::handshake::<_, RespBody>(io)
            .await
            .map_err(|e| {
                ZenError::with_source(ErrorKind::Fetch, "过滤列表 HTTP 连接失败", e)
            })?;
        tokio::spawn(async move {
            if let Err(e) = connection.with_upgrades().await {
                zlog_debug!("过滤列表连接结束: {e}");
            }
        });
        let response = sender.send_request(request).await.map_err(|e| {
            ZenError::with_source(ErrorKind::Fetch, "过滤列表请求失败", e)
        })?;
        let status = response.status();
        let headers = response.headers().clone();
        // HEAD 的响应没有正文（协议规定），读了也只会等到连接关闭；直接跳过。
        if !read_body {
            return Ok((status, headers, Vec::new()));
        }
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|e| ZenError::with_source(ErrorKind::Fetch, "读取过滤列表响应失败", e))?
            .to_bytes();
        Ok((status, headers, body.to_vec()))
    }
}

impl zen_filter::ListFetcher for HyperFetcher {
    fn fetch<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<Box<dyn Future<Output = zen_core::Result<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move { self.fetch_inner(url).await })
    }

    /// 条件请求（ETag/Last-Modified → 304）。ListStore 在缓存过期时传入验证器，
    /// 304 只刷新元数据、正文继续用磁盘副本（Go: `filterliststore.go:396-452`）。
    fn fetch_conditional<'a>(
        &'a self,
        url: &'a str,
        validators: zen_filter::list_store::CacheValidators,
    ) -> Pin<
        Box<dyn Future<Output = zen_core::Result<zen_filter::list_store::FetchResponse>> + Send + 'a>,
    > {
        Box::pin(async move { self.fetch_response(url, &validators).await })
    }

    /// HEAD 探针：只拿验证器与长度，用来判断“正文有没有变”，避免整份下载。
    fn probe_meta<'a>(
        &'a self,
        url: &'a str,
    ) -> Pin<
        Box<
            dyn Future<Output = zen_core::Result<Option<zen_filter::list_store::RemoteMeta>>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move { self.probe_meta_impl(url).await })
    }
}

/// 从响应头取字符串值；非 UTF-8 视为缺失（验证器失效只会退化为全量下载）。
fn header_string(headers: &HeaderMap, name: http::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

#[cfg(test)]
mod list_fetcher_tests {
    use super::*;
    use crate::proxy::RequestFilter;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use zen_filter::list_store::CacheValidators;
    use zen_filter::ListFetcher;

    /// 起一个只服务 `responses` 条请求的本地 HTTP/1.1 服务器；
    /// 返回 URL 与（join 后得到）收到的请求头文本，用于断言条件头确实发出。
    fn spawn_server(
        responses: Vec<String>,
    ) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 本地端口");
        let addr = listener.local_addr().expect("local_addr");
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let n = stream.read(&mut chunk).expect("read request");
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                requests.push(String::from_utf8_lossy(&buf).to_string());
                stream.write_all(response.as_bytes()).expect("write response");
                let _ = stream.flush();
            }
            requests
        });
        (
            format!("http://127.0.0.1:{}/list.txt", addr.port()),
            handle,
        )
    }

    #[tokio::test]
    async fn conditional_fetch_sends_validators_and_maps_304() {
        let (url, server) = spawn_server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"v1\"\r\nConnection: close\r\n\r\nhello"
                .to_string(),
            "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n".to_string(),
        ]);
        let fetcher = HyperFetcher::new().expect("构造 fetcher");

        // 第一次无条件 GET：拿正文与验证器。
        let first = fetcher.fetch(&url).await.expect("首次抓取");
        assert_eq!(first, b"hello");

        // 第二次带验证器：服务端回 304，正文为空、验证器保留。
        let second = fetcher
            .fetch_conditional(
                &url,
                CacheValidators {
                    etag: Some("\"v1\"".to_string()),
                    last_modified: None,
                },
            )
            .await
            .expect("条件抓取");
        assert!(second.not_modified, "304 必须映射为 not_modified=true");
        assert!(second.bytes.is_empty(), "304 的正文必须为空（用缓存副本）");
        assert_eq!(second.etag.as_deref(), Some("\"v1\""));

        let requests = server.join().expect("服务器线程结束");
        assert_eq!(requests.len(), 2);
        assert!(
            !requests[0].to_ascii_lowercase().contains("if-none-match"),
            "无条件 GET 不应带 If-None-Match：{}",
            requests[0]
        );
        assert!(
            requests[1]
                .to_ascii_lowercase()
                .contains("if-none-match: \"v1\""),
            "条件 GET 必须带 If-None-Match：{}",
            requests[1]
        );
    }

    #[tokio::test]
    async fn empty_validators_send_no_conditional_headers() {
        let (url, server) = spawn_server(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\nConnection: close\r\n\r\nbody"
                .to_string(),
        ]);
        let fetcher = HyperFetcher::new().expect("构造 fetcher");
        let response = fetcher
            .fetch_conditional(&url, CacheValidators::default())
            .await
            .expect("无条件抓取");
        assert!(!response.not_modified);
        assert_eq!(response.bytes, b"body");
        assert_eq!(
            response.last_modified.as_deref(),
            Some("Wed, 21 Oct 2015 07:28:00 GMT")
        );
        let requests = server.join().expect("服务器线程结束");
        let lower = requests[0].to_ascii_lowercase();
        assert!(!lower.contains("if-none-match"));
        assert!(!lower.contains("if-modified-since"));
    }

    #[test]
    fn filter_adapter_allow_rule_unblocks_live() {
        // 与真实链路一致：先 compact（生产 finalize 会压缩），再在压缩后的引擎上追加例外——
        // 验证 RuleStore 的 RwLock 插入确实能热生效（Go 为此单开了 liveExceptionStore）。
        let backend: Arc<dyn zen_filter::RulesBackend> = Arc::new(ZenRulesAdapter {
            inner: Arc::new(zen_rules::NetworkRules::new()),
        });
        let engine = Arc::new(zen_filter::FilterEngine::new(backend));
        let counts = engine.add_list_text("||ads.test^", "test", false);
        assert!(counts.rules >= 1, "测试规则应装载成功: {counts:?}");
        engine.finalize();

        let adapter = super::FilterAdapter {
            engine: engine.clone(),
            whitelist_port: Arc::new(AtomicU16::new(0)),
        };
        let mut req = nav_req("https://ads.test/page");
        let decision = adapter.handle_request(&mut req);
        assert!(decision.block.is_some(), "规则应先拦截");
        let body = String::from_utf8(decision.block.unwrap().body).unwrap();
        assert!(body.contains("临时放行本条规则"), "拦截页应有放行入口");
        assert!(!body.contains("{{ALLOW_URL}}"), "端口为 0 时应把占位符换成 #");

        // 模拟白名单服务收到 ?rule=||ads.test^：追加 @@ 例外后同一 URL 不再被拦。
        assert_eq!(adapter.allow_rule("||ads.test^").unwrap(), true);
        let mut req2 = nav_req("https://ads.test/page");
        assert!(
            adapter.handle_request(&mut req2).block.is_none(),
            "运行时加入的例外必须立即生效（无需重载列表）"
        );
    }

    #[test]
    fn filter_adapter_block_page_gets_whitelist_url() {
        let backend: Arc<dyn zen_filter::RulesBackend> = Arc::new(ZenRulesAdapter {
            inner: Arc::new(zen_rules::NetworkRules::new()),
        });
        let engine = Arc::new(zen_filter::FilterEngine::new(backend));
        engine.add_list_text("||ads.test^", "test", false);
        engine.finalize();
        let adapter = super::FilterAdapter {
            engine,
            whitelist_port: Arc::new(AtomicU16::new(23456)),
        };
        let mut req = nav_req("https://ads.test/page");
        let decision = adapter.handle_request(&mut req);
        let body = String::from_utf8(decision.block.unwrap().body).unwrap();
        assert!(
            body.contains("http://127.0.0.1:23456/allow-rule?rule=%7C%7Cads.test%5E&amp;returnTo=")
                || body.contains("http://127.0.0.1:23456/allow-rule?rule=%7C%7Cads.test%5E&returnTo="),
            "拦截页应带上白名单服务真实端口与编码后的规则: {body}"
        );
        assert!(body.contains("returnTo=https%3A%2F%2Fads.test%2Fpage"), "{body}");
    }

    /// 生产适配器必须把「是否可能改响应正文」转发给真实引擎。
    ///
    /// 背景：`ZenRulesAdapter` 是本文件的私有适配器（不是 `zen-filter` 里的
    /// `ZenRulesBackend`），trait 默认实现是 `false`——漏转发时规则能装上、能拦截，
    /// 但代理永远不为 `$jsonprune`/`$replace` 缓冲正文（2026-12-13 e2e 实测：
    /// `may_modify=false rules_need=false`，正文原样透传）。
    #[test]
    fn production_adapter_forwards_may_modify_response() {
        let backend: Arc<dyn zen_filter::RulesBackend> = Arc::new(ZenRulesAdapter {
            inner: Arc::new(zen_rules::NetworkRules::new()),
        });
        let engine = Arc::new(zen_filter::FilterEngine::new(backend));
        engine.add_list_text("||api.example^$jsonprune=$.adPlacements", "test", false);
        engine.finalize();

        let mut req = zen_core::types::ReqInfo::new(http::Method::GET, "https://api.example/v1/player");
        req.req_type = zen_core::types::RequestType::XmlHttpRequest;
        assert!(
            engine.may_modify_response(&req),
            "生产适配器必须转发 may_modify_response，否则代理不会为正文规则缓冲"
        );

        // 改判接口与请求类型无关：命中规则即应请求正文（保守上界）。
        let mut image = zen_core::types::ReqInfo::new(http::Method::GET, "https://api.example/v1/player");
        image.req_type = zen_core::types::RequestType::Image;
        assert!(engine.may_modify_response(&image));

        // 非改写类动作不应触发缓冲。
        let backend2: Arc<dyn zen_filter::RulesBackend> = Arc::new(ZenRulesAdapter {
            inner: Arc::new(zen_rules::NetworkRules::new()),
        });
        let engine2 = Arc::new(zen_filter::FilterEngine::new(backend2));
        engine2.add_list_text("||block.example^", "test", false);
        engine2.finalize();
        let mut blocked = zen_core::types::ReqInfo::new(http::Method::GET, "https://block.example/x");
        blocked.req_type = zen_core::types::RequestType::XmlHttpRequest;
        assert!(!engine2.may_modify_response(&blocked));
    }

    /// 构造"地址栏导航"请求：`is_user_navigation` 要求 Sec-Fetch-Dest=document 且
    /// mode=navigate/user=?1（Go fetchmeta.go:16-22），否则引擎只回 204 不渲染拦截页。
    fn nav_req(url: &str) -> zen_core::types::ReqInfo {
        let mut req = zen_core::types::ReqInfo::new(http::Method::GET, url);
        req.headers
            .insert("sec-fetch-dest", "document".parse().unwrap());
        req.headers
            .insert("sec-fetch-mode", "navigate".parse().unwrap());
        req
    }
}

/// BUG-22 回归：重载先热换缓存版（不联网）→ 后台更新 → 失败不回退。
///
/// 为什么单独一个模块：需要进程级串行（日志环形缓冲是全局的）、临时目录与本地
/// HTTP 服务器；与 `list_fetcher_tests`（条件请求细节）分开，失败时一眼看出是哪类。
#[cfg(test)]
mod reload_tests {
    use super::*;
    use crate::proxy::RequestFilter;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Mutex, MutexGuard};
    use zen_filter::ListFetcher;

    /// 日志断言 + 临时目录隔离需要串行（cargo test 默认多线程）。
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn env_lock() -> MutexGuard<'static, ()> {
        ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 临时目录：带进程号 + 序号 + 纳秒时间，并清掉同名残留，并行测试/上次残留互不污染。
    ///
    /// 为什么还要纳秒 + 清残留（2026-12-13 实测）：只用「pid + 序号」并不唯一——Windows 会回收
    /// PID，而本轮从未清理旧目录；某次 PID 撞上历史值时，`ConfigStore::load_from` 直接沿用
    /// 旧 `config.json`，于是上一轮写进去的 `filterUpdateIntervalHours: 5` / 上游 CA 会污染
    /// 本轮首断言（`filter_update_interval_effective_value_and_source` 5/100 红、
    /// `upstream_tls_config_reaches_proxy_assembly` 3/60 红，且两者总在同一轮同时红）。
    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zen-plus-reload-{tag}-{}-{n}-{stamp}",
            std::process::id()
        ));
        if dir.exists() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        dir
    }

    fn test_runtime() -> tokio::runtime::Runtime {
        // 多线程 runtime：测试里用同步 sleep 轮询状态，后台任务必须在别的 worker 上跑，
        // 否则 current_thread runtime 会被轮询循环独占、后台任务永远不被 poll。
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("建测试 runtime")
    }

    /// 固定返回同一份列表正文的 fetcher：用于"预先写入磁盘缓存"（不碰网络）。
    struct StaticFetcher(Vec<u8>);

    impl ListFetcher for StaticFetcher {
        fn fetch<'a>(
            &'a self,
            _url: &'a str,
        ) -> Pin<Box<dyn Future<Output = zen_core::Result<Vec<u8>>> + Send + 'a>> {
            let body = self.0.clone();
            Box::pin(async move { Ok(body) })
        }
    }

    /// 只有"测试列表 + 测试规则"的配置（清掉默认列表，避免测试去连真实网络）。
    fn test_config(dir: &std::path::Path, list_url: &str, rules: &[&str]) -> Arc<ConfigStore> {
        let config = Arc::new(ConfigStore::load_from(dir).expect("加载测试配置"));
        let url = list_url.to_string();
        let rules: Vec<String> = rules.iter().map(|r| r.to_string()).collect();
        config
            .update(|c| {
                c.filter.filter_lists = vec![zen_core::config::FilterList {
                    name: "测试列表".to_string(),
                    kind: zen_core::config::FilterListType::Custom,
                    url,
                    enabled: true,
                    trusted: false,
                    locales: Vec::new(),
                }];
                c.filter.rules = rules;
                Ok(())
            })
            .expect("写入测试配置");
        config
    }

    /// 用 `StaticFetcher` 把列表正文写进磁盘缓存（模拟"本机已有缓存"）。
    async fn seed_cache(cache_dir: &std::path::Path, url: &str, body: &str) {
        let store = zen_filter::ListStore::new(cache_dir.to_path_buf());
        store
            .get(&StaticFetcher(body.as_bytes().to_vec()), url, true)
            .await
            .expect("写缓存种子");
        assert!(
            store.content_path(url).exists(),
            "缓存正文应落盘: {:?}",
            store.content_path(url)
        );
    }

    /// 本地 HTTP 服务器：非阻塞 accept，记录命中次数；`stop()` 后线程退出。
    ///
    /// 用"命中次数"而不是"耗时不长"来断言不联网：慢网也能秒返回，
    /// 只有计数能证明请求确实没发出去。
    struct CountingServer {
        url: String,
        hits: Arc<AtomicUsize>,
        body: Arc<Mutex<&'static str>>,
        stop: Arc<AtomicBool>,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl CountingServer {
        fn start(body: &'static str) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("绑定本地端口");
            listener.set_nonblocking(true).expect("非阻塞监听");
            let addr = listener.local_addr().expect("local_addr");
            let hits = Arc::new(AtomicUsize::new(0));
            let body = Arc::new(Mutex::new(body));
            let stop = Arc::new(AtomicBool::new(false));
            let hits_thread = hits.clone();
            let body_thread = body.clone();
            let stop_thread = stop.clone();
            let join = std::thread::spawn(move || {
                while !stop_thread.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            hits_thread.fetch_add(1, Ordering::SeqCst);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                            let mut buf = Vec::new();
                            let mut chunk = [0u8; 1024];
                            loop {
                                match stream.read(&mut chunk) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        buf.extend_from_slice(&chunk[..n]);
                                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            let body = *body_thread.lock().unwrap();
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(response.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                url: format!("http://127.0.0.1:{}/list.txt", addr.port()),
                hits,
                body,
                stop,
                join: Some(join),
            }
        }

        /// 运行期换内容（模拟"本地列表服务端内容被用户改掉"，BUG-25b 的触发场景之一）。
        fn set_body(&self, body: &'static str) {
            *self.body.lock().unwrap() = body;
        }

        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }

        fn stop(mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    /// 轮询等到状态满足条件（缓存重建与后台下载都是异步的）。
    fn wait_status<F>(app: &App, want: F) -> ListUpdateStatus
    where
        F: Fn(&ListUpdateStatus) -> bool,
    {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let status = app.list_update_status();
            if want(&status) {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "等待列表更新状态超时，最后状态: {status:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    fn has_log(text: &str) -> bool {
        zen_core::log::recent(400)
            .iter()
            .any(|line| line.contains(text))
    }

    /// 全局日志缓冲里某段文案出现的次数。
    ///
    /// 单测共用同一个进程级环形缓冲，且同一进程内其它用例也会写同样的文案
    /// （例如 "规则已刷新"）；断言"本次是否新写了这一行"必须用计数增量，
    /// 不能用 `has_log` 的存在性——存在性会被别的用例污染（2026-12-10 实测：
    /// 串行跑也会因为前一个用例的残留行误判）。
    fn log_count(text: &str) -> usize {
        zen_core::log::recent(400)
            .iter()
            .filter(|line| line.contains(text))
            .count()
    }

    /// 等某段文案的出现次数超过 `above`（后台任务是异步的，不能轮询状态位代替）。
    fn wait_log_count_above(text: &str, above: usize) {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if log_count(text) > above {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "等待日志 {text:?} 出现超时（当前 {above} 条）: {:?}",
                zen_core::log::recent(40)
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// 已装引擎的装载序号（`EngineGate::install` 每真正换槽一次 +1）。
    fn installed_sequence(app: &App) -> u64 {
        app.engine_gate.installed.load(Ordering::SeqCst)
    }

    /// 槽里当前引擎的地址（`shared_filter()` 每次包一层新 Arc，不能用它的地址判换槽）。
    fn slot_engine_ptr(app: &App) -> *const () {
        let guard = app
            .filter
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::as_ptr(&guard) as *const ()
    }

    /// "重建并热替换确实发生"的统一判据：已装引擎序号必须前进 + 槽内引擎指针必须变化。
    ///
    /// 不能用 `shared_filter()` 返回的包装器地址判换槽：它每次调用都 `Arc::new` 新建，
    /// 两个临时包装器地址相等只说明堆块被复用（2026-12-13 实测：单线程 0/230 红、
    /// `--test-threads=8` 4/110 红，且红轮 left/right 的 addr 与 vtable 完全相同）。
    fn assert_rebuild_observed(
        seq_before: u64,
        seq_after: u64,
        slot_before: *const (),
        slot_after: *const (),
    ) {
        assert!(
            seq_after > seq_before,
            "内容变化时必须重建并热替换（已装引擎序号必须前进），否则真实列表更新会被静默丢弃：\
             seq_before={seq_before}, seq_after={seq_after}"
        );
        assert_ne!(
            slot_before, slot_after,
            "换槽后槽内引擎指针必须变化（包装器地址不可用，见 slot_engine_ptr 注释）"
        );
    }

    /// 子资源请求（非导航）被拦截 → 204；未命中 → 无拦截（0）。
    fn resource_status(filter: &Arc<dyn RequestFilter>, url: &str) -> u16 {
        let mut req = zen_core::types::ReqInfo::new(http::Method::GET, url);
        let decision = filter.handle_request(&mut req);
        decision.block.as_ref().map(|block| block.status).unwrap_or(0)
    }

    #[test]
    fn reload_with_fresh_cache_uses_cache_only_and_hot_swaps() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("fresh-cache");
            let server = CountingServer::start("||cached.test^\n");
            let url = server.url.clone();
            let config = test_config(&dir, &url, &["||user.test^"]);
            let app = App::new_for_tests(config, &dir).expect("组装 App");
            seed_cache(&dir.join("filters"), &url, "||cached.test^\n").await;

            let started = Instant::now();
            app.reload_rules().await.expect("缓存版重载");
            let elapsed = started.elapsed();
            // 后台更新是 reload_rules 末尾 spawn 的；先记下"重载后"的装载序号与
            // "跳过重建"日志的出现次数，才能判定后台那一次到底有没有再装引擎。
            let installed_after_reload = installed_sequence(&app);
            let skip_logs_before = log_count("列表更新完成：内容未变化");
            assert!(
                elapsed < std::time::Duration::from_secs(2),
                "缓存版重建必须 <2s，实际 {elapsed:?}"
            );
            assert!(
                has_log("规则已重新装载（缓存版"),
                "日志必须标注缓存版: {:?}",
                zen_core::log::recent(20)
            );
            assert_eq!(
                server.hits(),
                0,
                "缓存新鲜时重载不得联网（种子走 StaticFetcher，服务器一次都不该被连）"
            );

            // 热替换立刻生效：新引擎在代理用的同一个句柄上可见。
            let filter = app.shared_filter();
            assert_eq!(resource_status(&filter, "https://user.test/a.js"), 204);
            assert_eq!(resource_status(&filter, "https://cached.test/a.js"), 204);

            // 后台更新（列表新鲜 ⇒ 无需下载）最终必须回到 Updated，证明后台任务没被跳过。
            wait_status(&app, |s| matches!(s, ListUpdateStatus::Updated { .. }));
            // BUG-25b 修正后的语义：本地/回环列表在后台预检里**必须**真实抓取一次
            // （否则用户手改本地列表后，缓存 TTL 24h 内永远判"未变化"）；内容没变时仍然
            // 跳过整树重建（见下方装载序号断言）。远程 http(s) 列表仍按 TTL 复用缓存。
            assert!(
                server.hits() >= 1,
                "本地列表后台预检必须强制抓取一次才能发现用户手改（BUG-25b）"
            );
            // 内存峰值修复（docs/MEM_PEAK_FIX.md）：内容未变化时必须走"跳过重建"分支，
            // 不再整树重建（否则构建期新旧两套引擎同时驻留，工作集峰值≈2 倍）。
            wait_log_count_above("列表更新完成：内容未变化", skip_logs_before);
            assert_eq!(
                installed_sequence(&app),
                installed_after_reload,
                "内容未变化时不得再走整树重建+热替换分支（换槽=又建了一套引擎）"
            );
            server.stop();
        });
    }

    #[test]
    fn start_after_stop_reuses_engine_when_inputs_unchanged() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("start-reuse");
            let server = CountingServer::start("||cached.test^\n");
            let url = server.url.clone();
            let config = test_config(&dir, &url, &["||user.test^"]);
            let app = App::new_for_tests(config, &dir).expect("组装 App");
            seed_cache(&dir.join("filters"), &url, "||cached.test^\n").await;

            app.start().await.expect("首次启动");
            let first_seq = installed_sequence(&app);
            let first_ptr = slot_engine_ptr(&app);
            assert!(first_seq > 0, "首次启动无基线，必须真正建树并装入槽");
            assert_eq!(resource_status(&app.shared_filter(), "https://cached.test/a.js"), 204);
            app.stop().await.expect("第一次停止");
            assert_eq!(app.port(), None);
            let reuse_logs_before = log_count("启动：配置与磁盘缓存自上次建引擎起均未变化");

            app.start().await.expect("第二次启动");
            assert_eq!(installed_sequence(&app), first_seq, "未变输入 stop→start 不得再装引擎");
            assert_eq!(slot_engine_ptr(&app), first_ptr, "未变输入 stop→start 不得换槽");
            assert!(
                log_count("启动：配置与磁盘缓存自上次建引擎起均未变化") > reuse_logs_before,
                "必须走启动复用分支: {:?}",
                zen_core::log::recent(40)
            );
            // 复用的是同一棵真实引擎：规则命中与原来一致。
            assert_eq!(resource_status(&app.shared_filter(), "https://cached.test/a.js"), 204);
            assert_eq!(resource_status(&app.shared_filter(), "https://user.test/a.js"), 204);
            assert_eq!(resource_status(&app.shared_filter(), "https://other.test/a.js"), 0);
            app.stop().await.expect("第二次停止");
            server.stop();
        });
    }

    #[test]
    fn start_after_stop_rebuilds_when_inputs_changed() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("start-rebuild");
            let server = CountingServer::start("||cached.test^\n");
            let url = server.url.clone();
            let config = test_config(&dir, &url, &["||user.test^"]);
            let app = App::new_for_tests(config.clone(), &dir).expect("组装 App");
            seed_cache(&dir.join("filters"), &url, "||cached.test^\n").await;

            app.start().await.expect("首次启动");
            let first_seq = installed_sequence(&app);
            let first_ptr = slot_engine_ptr(&app);
            app.stop().await.expect("停止");
            // 只改配置侧输入：旧基线必须失配并重建，新规则立即生效、旧规则失效。
            config
                .update(|c| {
                    c.filter.rules = vec!["||changed.test^".to_string()];
                    Ok(())
                })
                .expect("改用户规则");
            app.start().await.expect("改规则后启动");
            assert!(installed_sequence(&app) > first_seq, "配置变了必须重建并换槽");
            assert_ne!(slot_engine_ptr(&app), first_ptr, "配置变了不得复用旧引擎");
            assert_eq!(resource_status(&app.shared_filter(), "https://changed.test/a.js"), 204);
            assert_eq!(resource_status(&app.shared_filter(), "https://user.test/a.js"), 0);

            app.stop().await.expect("停止");
            let seq_before_cache = installed_sequence(&app);
            // 只改磁盘缓存正文：指纹 snapshot 变了也必须重建。
            seed_cache(&dir.join("filters"), &url, "||cache2.test^\n").await;
            app.start().await.expect("改缓存后启动");
            assert!(installed_sequence(&app) > seq_before_cache, "缓存正文变了必须重建并换槽");
            assert_eq!(resource_status(&app.shared_filter(), "https://cache2.test/a.js"), 204);
            assert_eq!(resource_status(&app.shared_filter(), "https://cached.test/a.js"), 0);
            assert_eq!(resource_status(&app.shared_filter(), "https://changed.test/a.js"), 204);
            app.stop().await.expect("停止");
            server.stop();
        });
    }

    #[test]
    fn background_update_keeps_engine_pointer_when_lists_unchanged() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("no-rebuild");
            let server = CountingServer::start("||cached.test^\n");
            let url = server.url.clone();
            let config = test_config(&dir, &url, &["||user.test^"]);
            let app = App::new_for_tests(config, &dir).expect("组装 App");
            seed_cache(&dir.join("filters"), &url, "||cached.test^\n").await;

            app.reload_rules().await.expect("缓存版重载");
            let installed_after_reload = installed_sequence(&app);
            let before = slot_engine_ptr(&app);
            let skip_logs_before = log_count("列表更新完成：内容未变化");

            // 后台任务是异步的：等"跳过重建"这条日志（计数增量）才说明它跑完了，
            // 否则下面的断言可能跑在任务还没开始的时候，等于什么都没证明。
            wait_log_count_above("列表更新完成：内容未变化", skip_logs_before);

            assert_eq!(
                slot_engine_ptr(&app),
                before,
                "列表内容未变化时后台更新不得换槽（换了槽说明又建了一套引擎）"
            );
            assert_eq!(
                installed_sequence(&app),
                installed_after_reload,
                "列表内容未变化时不得再装引擎（装载序号不得前进）"
            );
            // BUG-25b：本地/回环列表预检强制抓取（hits 至少 1）；关键不变量仍是
            // "内容未变 ⇒ 不换槽、不重装引擎"（下方装载序号断言）。
            assert!(
                server.hits() >= 1,
                "本地列表预检必须强制抓取一次（BUG-25b）；内容未变时仍不得换引擎"
            );

            // 内容未变化 ⇒ 引擎仍在服务（规则命中不变）。
            let filter = app.shared_filter();
            assert_eq!(resource_status(&filter, "https://cached.test/a.js"), 204);
            assert_eq!(resource_status(&filter, "https://other.test/a.js"), 0);
            server.stop();
        });
    }

    #[test]
    fn changed_list_content_triggers_rebuild_and_hot_swap() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("changed-rebuild");
            let server = CountingServer::start("||fresh.test^\n");
            let url = server.url.clone();
            let config = test_config(&dir, &url, &["||user.test^"]);
            let app = App::new_for_tests(config, &dir).expect("组装 App");
            // 反向对照（内存峰值修复不能变成"永远不更新"）：种一份旧内容缓存，再删掉
            // 元数据 ⇒ 取列表按"无缓存"处理，后台必须真实下载；正文与旧缓存不同 ⇒
            // changed=true ⇒ 必须重建并热替换。
            seed_cache(&dir.join("filters"), &url, "||stale.test^\n").await;
            let store = zen_filter::ListStore::new(dir.join("filters"));
            std::fs::remove_file(store.meta_path(&url)).expect("删缓存元数据");

            app.reload_rules().await.expect("缓存版重载");
            let slot_before = slot_engine_ptr(&app);
            let seq_before = installed_sequence(&app);
            assert_eq!(
                resource_status(&app.shared_filter(), "https://stale.test/a.js"),
                0,
                "元数据缺失 ⇒ 缓存版重建拿不到列表内容（只有用户规则）"
            );

            wait_status(&app, |s| matches!(s, ListUpdateStatus::Updated { .. }));
            let slot_after = slot_engine_ptr(&app);
            let seq_after = installed_sequence(&app);
            assert_rebuild_observed(seq_before, seq_after, slot_before, slot_after);
            assert!(server.hits() >= 1, "缓存缺失时必须联网下载");
            let filter = app.shared_filter();
            assert_eq!(
                resource_status(&filter, "https://fresh.test/a.js"),
                204,
                "新列表内容必须在新引擎里生效"
            );
            assert_eq!(resource_status(&filter, "https://user.test/a.js"), 204);
            assert_eq!(
                resource_status(&filter, "https://stale.test/a.js"),
                0,
                "旧列表内容必须被替换"
            );
            server.stop();
        });
    }

    /// 负样本控制：把同一判据用在"没有发生重建"的状态上，**必须判定失败**。
    ///
    /// 若判据被弱化成恒真（例如又拿包装器地址比较、或忽略装载序号），本用例立刻红，
    /// 因此它防的是"把缺陷洗白"。运行期用 `catch_unwind` 抓原始 panic 文本作证据。
    #[test]
    fn rebuild_detector_rejects_unchanged_engine() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("rebuild-detector-negative");
            let server = CountingServer::start("||same.test^\n");
            let url = server.url.clone();
            let config = test_config(&dir, &url, &["||user.test^"]);
            let app = App::new_for_tests(config, &dir).expect("组装 App");
            seed_cache(&dir.join("filters"), &url, "||same.test^\n").await;

            // 列表内容与服务端一致 ⇒ 后台走"内容未变化"分支：不重建、不换槽。
            app.reload_rules().await.expect("缓存版重载");
            let seq_before = installed_sequence(&app);
            let slot_before = slot_engine_ptr(&app);
            let skip_logs_before = log_count("列表更新完成：内容未变化");
            wait_log_count_above("列表更新完成：内容未变化", skip_logs_before);
            let seq_after = installed_sequence(&app);
            let slot_after = slot_engine_ptr(&app);
            assert_eq!(seq_after, seq_before, "前提：内容未变化路径不得换槽");
            assert_eq!(slot_after, slot_before, "前提：内容未变化路径槽内引擎不变");

            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_rebuild_observed(seq_before, seq_after, slot_before, slot_after);
            }));
            let payload = match caught {
                Ok(()) => panic!("负样本失效：未重建时判据竟然通过，说明判据被洗白成恒真"),
                Err(payload) => payload,
            };
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_else(|| "（panic 文本无法解码）".to_string());
            println!("NEGATIVE_CONTROL_PANIC={message}");
            server.stop();
        });
    }

    /// 回归用例（2026-12-10，lead 报告"规则更新后不生效"风险）：预检必须能识别
    /// "磁盘缓存里已经有当前引擎没装载过的内容"。
    ///
    /// 场景：缓存 C0 建成引擎后，绕开 App 直接把缓存改写成 C1（对应另一写入方只写
    /// 缓存、不换引擎的路径：周期刷新 `ListUpdateTrigger::Tick` 的语义就是这样，
    /// 另一实例/外部工具改缓存同理），且元数据保持新鲜、本地服务端也已是 C1
    /// （BUG-25b 后本地列表预检会真实抓取，抓到的就是 C1 本身）⇒ "下载 vs 缓存"看不出差异。
    /// 此时"本次下载 vs 刷新前缓存"的比较看不到任何差异（下载返回的就是新鲜缓存），
    /// 只有把**刷新后的缓存指纹**与**建引擎时记录的指纹**比才会发现变过。
    #[test]
    fn externally_rewritten_cache_triggers_rebuild() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("ext-rewrite");
            let server = CountingServer::start("||old.test^\n");
            let url = server.url.clone();
            let config = test_config(&dir, &url, &["||user.test^"]);
            let app = App::new_for_tests(config, &dir).expect("组装 App");
            let cache_dir = dir.join("filters");
            seed_cache(&cache_dir, &url, "||old.test^\n").await;

            // 先用缓存版建引擎，并等它自己那次后台刷新结束（不让它和本测试抢缓存/引擎）。
            // BUG-25b 之后本地列表预检会强制抓取一次；此时服务端内容与缓存一致
            // ⇒ changed=false ⇒ 仍然跳过重建（本用例的"未变化档"前提不变）。
            app.reload_rules().await.expect("缓存版重载");
            wait_status(&app, |s| matches!(s, ListUpdateStatus::Updated { .. }));
            let hits_after_first_update = server.hits();
            assert_eq!(
                resource_status(&app.shared_filter(), "https://old.test/a.js"),
                204,
                "缓存版必须已装载 old.test"
            );
            assert_eq!(
                resource_status(&app.shared_filter(), "https://fresh.test/a.js"),
                0,
                "此时尚未装载服务端内容（还没进缓存）"
            );
            let installed_before = installed_sequence(&app);
            let rebuild_logs_before = log_count("列表更新完成，规则已刷新");

            // 绕开 App 改写缓存（模拟"只写缓存、不换引擎"的写入方）：内容变、元数据新鲜。
            // 同时把本地服务端内容换成同一份 C1 —— BUG-25b 后预检会真实抓取，抓到的就是 C1，
            // 于是"下载 vs 缓存"看不出变化，只有"刷新后缓存指纹 vs 建引擎时基线"能发现差异，
            // 这正是本用例要守的第二判据。
            server.set_body("||new.test^\n");
            let store = zen_filter::ListStore::new(cache_dir.clone());
            store
                .get(&StaticFetcher(b"||new.test^\n".to_vec()), &url, true)
                .await
                .expect("改写缓存");
            assert_eq!(
                server.hits(),
                hits_after_first_update,
                "改写缓存由测试自己的 StaticFetcher 完成，不得额外联网"
            );

            // 再触发一次后台更新：只比较"下载 vs 缓存"的旧判据会误判未变。
            app.spawn_list_update();
            wait_status(&app, |s| matches!(s, ListUpdateStatus::Updated { .. }));
            wait_log_count_above("列表更新完成，规则已刷新", rebuild_logs_before);

            assert!(
                installed_sequence(&app) > installed_before,
                "磁盘缓存内容已变（当前引擎没装载过），后台更新必须重建并热替换，\
                 否则真实列表更新会被静默丢弃（一直用旧引擎）"
            );
            let filter = app.shared_filter();
            assert_eq!(
                resource_status(&filter, "https://new.test/a.js"),
                204,
                "改写过的新缓存内容必须在新引擎里生效"
            );
            assert_eq!(
                resource_status(&filter, "https://old.test/a.js"),
                0,
                "旧内容必须被替换"
            );
            server.stop();
        });
    }

    #[test]
    fn reload_without_cache_downloads_in_background_and_keeps_engine_on_failure() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("no-cache");
            // 端口先绑再放（连接被拒，快速失败）：模拟"无缓存 + 网络不可达"。
            let closed_url = {
                let listener = TcpListener::bind("127.0.0.1:0").expect("绑端口");
                let port = listener.local_addr().expect("addr").port();
                drop(listener);
                format!("http://127.0.0.1:{port}/list.txt")
            };
            let config = test_config(&dir, &closed_url, &["||user.test^"]);
            let app = App::new_for_tests(config, &dir).expect("组装 App");

            // 首次重载（无缓存）：仍必须快（缓存路径不联网），只是列表规则为 0。
            let started = Instant::now();
            app.reload_rules().await.expect("无缓存重载也不得失败");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "无缓存时重载也必须快，实际 {:?}",
                started.elapsed()
            );
            assert!(
                has_log("规则已重新装载（缓存版 1 条"),
                "日志应显示缓存版 1 条（用户规则）: {:?}",
                zen_core::log::recent(20)
            );

            // 后台下载失败：状态 Failed，但已装载的引擎保持可用（用户规则仍生效）。
            let failed = wait_status(&app, |s| matches!(s, ListUpdateStatus::Failed { .. }));
        let ListUpdateStatus::Failed { message, .. } = failed else {
                unreachable!("刚断言是 Failed")
            };
            assert!(!message.is_empty(), "失败状态必须带原因");
            assert!(
                has_log("后台刷新过滤列表失败"),
                "失败必须落 WARN 日志: {:?}",
                zen_core::log::recent(40)
            );
            let filter = app.shared_filter();
            assert_eq!(
                resource_status(&filter, "https://user.test/a.js"),
                204,
                "下载失败不得回退已装载的缓存版规则"
            );
            assert_eq!(
                resource_status(&filter, "https://other.test/a.js"),
                0,
                "未命中规则不得拦截"
            );
            assert!(app.port().is_none(), "未启动代理时重载不应绑定端口");
        });
    }

    #[test]
    fn hot_swap_applies_new_rules_immediately() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("hot-swap");
            let server = CountingServer::start("||cached.test^\n");
            let url = server.url.clone();
            let config = test_config(&dir, &url, &["||user.test^"]);
            let app = App::new_for_tests(config.clone(), &dir).expect("组装 App");
            seed_cache(&dir.join("filters"), &url, "||cached.test^\n").await;

            app.reload_rules().await.expect("首次重载");
            // 等首次后台更新结束：否则它可能用旧配置重建引擎，覆盖下面的新规则（真实竞态）。
            wait_status(&app, |s| !matches!(s, ListUpdateStatus::Updating));
            let filter = app.shared_filter();
            assert_eq!(resource_status(&filter, "https://user.test/a.js"), 204);
            assert_eq!(resource_status(&filter, "https://blocked.test/a.js"), 0);

            // 配置新增规则 → 重载 → 同一个句柄立刻看到新规则（204）。
            config
                .update(|c| {
                    c.filter.rules = vec![
                        "||user.test^".to_string(),
                        "||blocked.test^".to_string(),
                    ];
                    Ok(())
                })
                .expect("更新规则");
            app.reload_rules().await.expect("第二次重载");
            assert_eq!(
                resource_status(&filter, "https://blocked.test/a.js"),
                204,
                "热替换后新规则必须立即生效（无需重启监听/重建句柄）"
            );
            wait_status(&app, |s| !matches!(s, ListUpdateStatus::Updating));
            server.stop();
        });
    }

    // --- P6 配置能力（docs/CONFIG_CAPABILITIES.md） ---

    /// 环境变量镜像的值归一化（Go `u.String()`）：补默认端口、带认证、IPv6 加括号、无尾斜杠。
    #[test]
    fn upstream_env_url_normalizes_like_go() {
        let http = UpstreamProxy::from_url("HTTP://User:pass@127.0.0.1:7890")
            .expect("parse http");
        assert_eq!(
            upstream_env_url(&http),
            "http://User:pass@127.0.0.1:7890"
        );
        let socks = UpstreamProxy::from_url("socks5://127.0.0.1").expect("parse socks5");
        assert_eq!(upstream_env_url(&socks), "socks5://127.0.0.1:1080");
        let https = UpstreamProxy::from_url("https://u:p@[::1]").expect("parse https ipv6");
        assert_eq!(upstream_env_url(&https), "https://u:p@[::1]:443");
    }

    /// Go `SyncUpstreamEnv` 三分支（`upstreamchain.go:157-172`）：有上游写、设为过才清、否则不动。
    #[test]
    fn plan_upstream_env_three_way() {
        let proxy = UpstreamProxy::from_url("http://127.0.0.1:7890").expect("parse");
        assert_eq!(
            plan_upstream_env(Some(&proxy), UpstreamSource::Env, false),
            UpstreamEnvPlan::Set {
                url: "http://127.0.0.1:7890".to_string(),
                source: UpstreamSource::Env,
            }
        );
        // 设为过（owned）→ 停用时要清理；没设过 → 用户原值不动。
        assert_eq!(
            plan_upstream_env(None, UpstreamSource::Default, true),
            UpstreamEnvPlan::Clear
        );
        assert_eq!(
            plan_upstream_env(None, UpstreamSource::Default, false),
            UpstreamEnvPlan::Leave
        );
    }

    /// 实际写入/清理：只碰传入的变量名与归属标记，不污染真实 `HTTP_PROXY`。
    ///
    /// 用独立变量名而不是 `HTTP_PROXY`：`cargo test` 并行跑，改真名会让其它用例
    /// （构造 App 时会读 `ZEN_UPSTREAM_PROXY`）看到不该有的上游。
    #[test]
    fn sync_upstream_env_sets_and_clears_owned_vars() {
        const NAMES: [&str; 2] = ["ZEN_CFGCAP_PROXY_A", "ZEN_CFGCAP_PROXY_B"];
        let owned = AtomicBool::new(false);
        let resolved = ResolvedUpstream {
            value: Some("http://user:pass@127.0.0.1:7890".to_string()),
            source: UpstreamSource::Env,
        };
        let plan = sync_upstream_env_with(&resolved, &NAMES, &owned);
        assert_eq!(
            plan,
            UpstreamEnvPlan::Set {
                url: "http://user:pass@127.0.0.1:7890".to_string(),
                source: UpstreamSource::Env,
            }
        );
        for name in NAMES {
            assert_eq!(
                std::env::var(name).as_deref(),
                Ok("http://user:pass@127.0.0.1:7890"),
                "{name} 应被写入"
            );
        }
        assert!(owned.load(Ordering::SeqCst));

        // 停用上游 + 本进程设过 → 清掉（Go `upstreamEnvOwned` 分支）。
        let plan = sync_upstream_env_with(
            &ResolvedUpstream {
                value: None,
                source: UpstreamSource::Default,
            },
            &NAMES,
            &owned,
        );
        assert_eq!(plan, UpstreamEnvPlan::Clear);
        for name in NAMES {
            assert!(std::env::var(name).is_err(), "{name} 应被清除");
        }
        assert!(!owned.load(Ordering::SeqCst));

        // 用户自己设的变量：未配置上游 + 不归本进程 → 原样保留（Go 同款）。
        std::env::set_var("ZEN_CFGCAP_PROXY_A", "http://user.example:3128");
        let foreign = AtomicBool::new(false);
        let plan = sync_upstream_env_with(
            &ResolvedUpstream {
                value: None,
                source: UpstreamSource::Default,
            },
            &NAMES,
            &foreign,
        );
        assert_eq!(plan, UpstreamEnvPlan::Leave);
        assert_eq!(
            std::env::var("ZEN_CFGCAP_PROXY_A").as_deref(),
            Ok("http://user.example:3128"),
            "用户原值不得被清"
        );
        std::env::remove_var("ZEN_CFGCAP_PROXY_A");
    }

    /// 非法值：只告警、不写变量、**不回退**（Go `upstreamchain.go:167-170`）；设过则清理。
    #[test]
    fn invalid_upstream_value_is_ignored_without_fallback() {
        let resolved = ResolvedUpstream {
            value: Some("ftp://192.0.2.1:21".to_string()),
            source: UpstreamSource::Env,
        };
        assert!(
            resolve_upstream_proxy(&resolved).is_none(),
            "非法值必须被忽略（不回退配置）"
        );
        let owned = AtomicBool::new(true);
        let plan = sync_upstream_env_with(&resolved, &["ZEN_CFGCAP_PROXY_C"], &owned);
        assert_eq!(plan, UpstreamEnvPlan::Clear, "设过且值变非法 → 清理，不回退用户原值");
        assert!(std::env::var("ZEN_CFGCAP_PROXY_C").is_err());
    }

    /// `filter.filterUpdateIntervalHours` 生效值（Go `config.go:253-266`）：缺省 1h、显式原样。
    #[test]
    fn filter_update_interval_effective_value_and_source() {
        use zen_core::config::ConfigValueSource;
        let dir = temp_dir("cfgcap-interval");
        let config = Arc::new(ConfigStore::load_from(&dir).expect("加载配置"));
        let got = config.filter_update_interval();
        assert_eq!(
            (got.hours, got.source),
            (
                zen_core::config::DEFAULT_FILTER_UPDATE_INTERVAL_HOURS,
                ConfigValueSource::Default
            )
        );
        config
            .update(|c| {
                c.filter.update_interval_hours = 5;
                Ok(())
            })
            .expect("设置刷新间隔");
        let got = config.filter_update_interval();
        assert_eq!((got.hours, got.source), (5, ConfigValueSource::Config));
    }

    /// `upstream.tls.*` 从配置到上游装配的映射（默认不启用 + 显式配置两条）。
    #[test]
    fn upstream_tls_config_reaches_proxy_assembly() {
        use zen_core::config::ConfigValueSource;
        let dir = temp_dir("upstream-tls-config");
        let config = Arc::new(ConfigStore::load_from(&dir).expect("加载配置"));
        // 默认：两项都不启用，来源=default。
        assert_eq!(
            config.upstream().tls_effective(),
            (None, false, ConfigValueSource::Default)
        );
        config
            .update(|c| {
                c.proxy.upstream.enabled = true;
                c.proxy.upstream.kind = Some(zen_core::config::UpstreamProxyType::Https);
                c.proxy.upstream.host = "127.0.0.1".to_string();
                c.proxy.upstream.port = 8443;
                c.proxy.upstream.tls.ca_file = "C:/tmp/upstream-ca.pem".to_string();
                Ok(())
            })
            .expect("设置上游 TLS");
        let (ca_file, insecure, source) = config.upstream().tls_effective();
        assert_eq!(
            ca_file.as_deref(),
            Some(std::path::Path::new("C:/tmp/upstream-ca.pem"))
        );
        assert!(!insecure);
        assert_eq!(source, ConfigValueSource::Config);
        let resolved = config.resolve_upstream();
        let proxy = resolve_upstream_proxy_with_tls(&resolved, upstream_tls_options(&config))
            .expect("按配置装配上游");
        assert_eq!(
            proxy.tls,
            UpstreamTlsOptions {
                ca_file,
                insecure: false,
                source
            }
        );
        assert_eq!(proxy.kind, UpstreamKind::Https);
    }

    /// 竞态修复的单元级回归（docs/RELOAD_RACE_FIX.md）：
    /// 后开工的构建先完成时，先开工的旧配置快照引擎不得覆盖它。
    #[test]
    fn engine_gate_discards_stale_sequence_install() {
        let make_engine = |backend: &Arc<dyn zen_filter::RulesBackend>| {
            Arc::new(zen_filter::FilterEngine::new(backend.clone()))
        };
        let backend: Arc<dyn zen_filter::RulesBackend> = Arc::new(ZenRulesAdapter {
            inner: Arc::new(zen_rules::NetworkRules::new()),
        });
        let slot: SharedFilterSlot = Arc::new(RwLock::new(
            Arc::new(FilterAdapter {
                engine: make_engine(&backend),
                whitelist_port: Arc::new(AtomicU16::new(0)),
            }) as Arc<dyn RequestFilter>,
        ));
        let port = Arc::new(AtomicU16::new(0));
        let gate = EngineGate::new();
        let stale = gate.next_build(); // 后台更新先开工（旧配置快照）
        let fresh = gate.next_build(); // 用户重载后开工（新配置）
        assert!(gate.install(&slot, &port, make_engine(&backend), fresh).installed);
        let installed = slot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        assert!(
            !gate.install(&slot, &port, make_engine(&backend), stale).installed,
            "旧序号的引擎必须被丢弃"
        );
        let after = slot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        assert!(
            Arc::ptr_eq(&installed, &after),
            "旧序号引擎不得覆盖已装的较新引擎"
        );
        assert_eq!(gate.installed.load(Ordering::SeqCst), fresh);
        // 同序号再次装载允许（例如同一构建的幂等重试），但仍以先装者为槽位。
        assert!(gate.install(&slot, &port, make_engine(&backend), fresh).installed);
    }

    fn digest(url: &str, len: u64, hash: u64) -> zen_filter::ListCacheDigest {
        zen_filter::ListCacheDigest {
            url: url.to_string(),
            len,
            hash,
        }
    }

    fn inputs(config_hash: u64, snapshot: Option<Vec<zen_filter::ListCacheDigest>>) -> EngineInputs {
        EngineInputs {
            config_hash,
            snapshot,
        }
    }

    /// 保存后重载的跳过闸门：只有配置输入 + 缓存正文指纹都"可证明相同"才允许跳过。
    #[test]
    fn reload_skip_requires_proven_identical_inputs() {
        let snap = Some(vec![digest("https://a", 3, 7)]);
        let now = inputs(11, snap.clone());
        // 基线逐项相同且缓存指纹可读 ⇒ 跳过（这就是"同一份配置再保存一次"的快路径）。
        assert!(reload_can_skip(Some(&now), &now));
        // 没有基线：不知道槽里引擎从哪份输入建出来，必须重建。
        assert!(!reload_can_skip(None, &now));
        // 缓存指纹读不出：无法证明未变，必须重建（即使两次都是 None 也不能当"相同"）。
        assert!(!reload_can_skip(
            Some(&inputs(11, None)),
            &inputs(11, None)
        ));
        // 配置侧变了（用户规则/启用列表/信任位/regexFallback）⇒ 必须重建。
        assert!(!reload_can_skip(
            Some(&inputs(11, snap.clone())),
            &inputs(12, snap.clone())
        ));
        // 缓存正文变了（长度或哈希任一不同）⇒ 必须重建。
        assert!(!reload_can_skip(
            Some(&inputs(11, snap.clone())),
            &inputs(11, Some(vec![digest("https://a", 4, 7)]))
        ));
        assert!(!reload_can_skip(
            Some(&inputs(11, snap.clone())),
            &inputs(11, Some(vec![digest("https://a", 3, 8)]))
        ));
        // 列表多了/少了一条 ⇒ 指纹列表长度不同 ⇒ 必须重建。
        assert!(!reload_can_skip(
            Some(&inputs(11, snap.clone())),
            &inputs(
                11,
                Some(vec![digest("https://a", 3, 7), digest("https://b", 1, 2)])
            )
        ));
        // 本次指纹读不出 ⇒ 必须重建。
        assert!(!reload_can_skip(Some(&inputs(11, snap)), &inputs(11, None)));
    }

    /// 缺缓存的合法降级配置：缺失本身要能进入快照比较（否则 start 复用永远不触发）；
    /// 同一缺状态可复用，缓存恢复后必须因摘要变化而重建。
    #[test]
    fn cache_snapshot_marks_missing_list_and_stays_equal_until_restored() {
        let dir = temp_dir("missing-cache-marker");
        let url = "https://missing.invalid/filter.txt";
        let config = test_config(&dir, url, &[]);
        let cache_dir = dir.join("filters");
        std::fs::create_dir_all(&cache_dir).expect("建缓存目录");

        let before = list_cache_snapshot(&config, &cache_dir).expect("缺缓存也应得到可比较的指纹");
        assert!(
            before
                .iter()
                .any(|d| d.url == url && d.len == u64::MAX && d.hash == 0),
            "缺 .cache.txt 应留下缺失标记: {before:?}"
        );
        let now = list_cache_snapshot(&config, &cache_dir).expect("第二次读指纹");
        assert_eq!(before, now);
        let baseline = EngineInputs {
            config_hash: 11,
            snapshot: Some(before.clone()),
        };
        assert!(reload_can_skip(
            Some(&baseline),
            &EngineInputs {
                config_hash: 11,
                snapshot: Some(now),
            }
        ));

        let store = zen_filter::ListStore::new(cache_dir.clone());
        let body = b"||new.test^\n";
        std::fs::write(store.content_path(url), body).expect("写缓存正文");
        let after = list_cache_snapshot(&config, &cache_dir).expect("缓存出现后的指纹");
        assert!(
            after
                .iter()
                .any(|d| d.url == url && d.len == body.len() as u64 && d.hash != 0),
            "缓存出现后应变为真实摘要: {after:?}"
        );
        assert_ne!(before, after);
        assert!(!reload_can_skip(
            Some(&baseline),
            &EngineInputs {
                config_hash: 11,
                snapshot: Some(after),
            }
        ));
    }

    /// 2026-12-16 用户令 m00001 回归：后台订阅核对只更新缓存文件，**不得重建/热替换引擎**；
    /// 新缓存留到下次点「启动」时由 `start()` 同款 `CacheOnly` 构建装载。
    ///
    /// 反例（若回归）：`sync_round` 之后像旧版 `rebuild_after_sync` 那样重建并换槽，
    /// 则已装引擎序号前进、槽指针变化、新规则立刻在当前引擎生效——本用例三处都会红。
    #[test]
    fn sync_round_updates_cache_without_hot_swap_and_next_start_loads_it() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("sync-no-hotswap");
            let server = CountingServer::start("||fresh.test^\n");
            let url = server.url.clone();
            let config = test_config(&dir, &url, &["||user.test^"]);
            let app = App::new_for_tests(config, &dir).expect("组装 App");
            let cache_dir = dir.join("filters");
            let store = zen_filter::ListStore::new(cache_dir.clone());
            // 旧缓存（槽内旧引擎装载的规则）。
            seed_cache(&cache_dir, &url, "||stale.test^\n").await;

            // 用「启动」同款路径（CacheOnly 建引擎 + apply_engine）把旧缓存装进槽，模拟代理在跑。
            // 必须在删元数据之前建引擎：元数据缺失时 CacheOnly 构建拿不到列表正文（只有用户规则）。
            let sequence = app.engine_gate.next_build();
            let outcome = build_engine_impl(
                &app.config,
                &app.stats,
                FetchMode::CacheOnly,
                &app.filter_cache_dir,
                None,
                None,
            )
            .await
            .expect("旧缓存建引擎");
            let snapshot = outcome.snapshot.clone();
            let inputs = outcome.inputs;
            let installed = app.apply_engine(
                outcome.engine.expect("CacheOnly 构建必定产出引擎"),
                sequence,
            );
            assert!(installed.installed, "旧缓存引擎必须安装成功");
            app.set_engine_list_snapshot(snapshot);
            app.set_engine_inputs(inputs);
            release_deferred(installed.released);
            assert_eq!(
                resource_status(&app.shared_filter(), "https://stale.test/a.js"),
                204,
                "前置：槽内旧引擎应拦截 stale.test"
            );
            let seq_before = installed_sequence(&app);
            let slot_before = slot_engine_ptr(&app);
            let hot_swap_logs_before = log_count("列表已热替换");
            let cache_logs_before = log_count("内容已写入本地缓存");
            // 删元数据 ⇒ sync_round 判到期并按“无缓存元数据”全量核对内容（正文用于比对）。
            std::fs::remove_file(store.meta_path(&url)).expect("删缓存元数据");

            // 跑一轮后台核对：服务端内容已变（fresh），必须把新正文写进缓存文件。
            let updated = app.sync_round(3600).await;
            assert_eq!(updated, 1, "内容变化必须被后台核对发现并写缓存");
            let cached =
                std::fs::read_to_string(store.content_path(&url)).expect("读缓存正文");
            assert!(
                cached.contains("fresh.test"),
                "新内容必须已写入缓存文件: {cached:?}"
            );
            assert!(
                server.hits() >= 1,
                "元数据缺失时必须联网确认内容（hits={}）",
                server.hits()
            );
            assert!(
                log_count("内容已写入本地缓存") > cache_logs_before,
                "日志必须说明已写入缓存、下次点「启动」生效: {:?}",
                zen_core::log::recent(20)
            );
            assert_eq!(
                log_count("列表已热替换"),
                hot_swap_logs_before,
                "后台核对不得出现热替换日志: {:?}",
                zen_core::log::recent(40)
            );

            // 关键断言：后台核对不得重建 / 不得换槽。
            assert_eq!(
                installed_sequence(&app),
                seq_before,
                "后台订阅核对不得重建引擎（已装引擎序号不得前进）"
            );
            assert_eq!(
                slot_engine_ptr(&app),
                slot_before,
                "后台订阅核对不得换槽/热替换"
            );
            let current = app.shared_filter();
            assert_eq!(
                resource_status(&current, "https://stale.test/a.js"),
                204,
                "取消热替换后，当前引擎继续用旧规则，直到下次点「启动」"
            );
            assert_eq!(
                resource_status(&current, "https://fresh.test/a.js"),
                0,
                "新缓存不得在当前引擎立即生效（否则就是热替换了）"
            );

            // 下次点「启动」：同款 CacheOnly 构建读到的应是新缓存，fresh 规则立即生效。
            let next = build_engine_impl(
                &app.config,
                &app.stats,
                FetchMode::CacheOnly,
                &app.filter_cache_dir,
                None,
                None,
            )
            .await
            .expect("新缓存建引擎");
            let next_engine: Arc<dyn RequestFilter> = Arc::new(FilterAdapter {
                engine: next.engine.expect("CacheOnly 构建必定产出引擎"),
                whitelist_port: Arc::new(AtomicU16::new(0)),
            });
            assert_eq!(
                resource_status(&next_engine, "https://fresh.test/a.js"),
                204,
                "下次点「启动」按缓存建引擎后，新规则必须生效"
            );
            assert_eq!(
                resource_status(&next_engine, "https://stale.test/a.js"),
                0,
                "新缓存不应再含旧规则 stale.test"
            );
            server.stop();
        });
    }

    /// 2026-12-16 用户令 m00001 失败路径回归：后台核对失败（列表不可达）时
    /// **不得改写缓存正文、不得重建/换槽**，旧引擎继续服务且失败计数 +1。
    #[test]
    fn sync_round_failure_keeps_cache_and_does_not_rebuild() {
        let _guard = env_lock();
        let runtime = test_runtime();
        runtime.block_on(async {
            let dir = temp_dir("sync-failure");
            // 回环 1 端口：连接被拒、不依赖外网也不等待 60 s 超时。
            let url = "http://127.0.0.1:1/list.txt".to_string();
            let config = test_config(&dir, &url, &["||user.test^"]);
            let app = App::new_for_tests(config, &dir).expect("组装 App");
            let cache_dir = dir.join("filters");
            let store = zen_filter::ListStore::new(cache_dir.clone());
            seed_cache(&cache_dir, &url, "||stale.test^\n").await;

            // 先用「启动」同款路径装旧缓存引擎（模拟代理在跑）。
            let sequence = app.engine_gate.next_build();
            let outcome = build_engine_impl(
                &app.config,
                &app.stats,
                FetchMode::CacheOnly,
                &app.filter_cache_dir,
                None,
                None,
            )
            .await
            .expect("旧缓存建引擎");
            let snapshot = outcome.snapshot.clone();
            let inputs = outcome.inputs;
            let installed = app.apply_engine(
                outcome.engine.expect("CacheOnly 构建必定产出引擎"),
                sequence,
            );
            assert!(installed.installed, "旧缓存引擎必须安装成功");
            app.set_engine_list_snapshot(snapshot);
            app.set_engine_inputs(inputs);
            release_deferred(installed.released);
            let body_before =
                std::fs::read(store.content_path(&url)).expect("读旧缓存正文");
            let seq_before = installed_sequence(&app);
            let slot_before = slot_engine_ptr(&app);
            std::fs::remove_file(store.meta_path(&url)).expect("删缓存元数据");

            let updated = app.sync_round(3600).await;
            assert_eq!(updated, 0, "失败轮不得报告更新条数");
            let status = app.sync_status();
            assert_eq!(status.checked, 1, "失败也必须计入已核对");
            assert_eq!(status.failed, 1, "不可达列表必须计入失败");
            assert_eq!(
                std::fs::read(store.content_path(&url)).expect("回读缓存正文"),
                body_before,
                "核对失败不得改写缓存正文"
            );
            assert_eq!(
                installed_sequence(&app),
                seq_before,
                "核对失败不得重建引擎（装载序号不得前进）"
            );
            assert_eq!(
                slot_engine_ptr(&app),
                slot_before,
                "核对失败不得换槽"
            );
            assert_eq!(
                resource_status(&app.shared_filter(), "https://stale.test/a.js"),
                204,
                "核对失败后旧引擎必须继续按旧规则服务"
            );
        });
    }
}

/// 生效的核对间隔（小时）与来源（`config`／`default`）。
///
/// 用户令 m01156：**默认 2 小时**核对一次（取代 m00001 ③ 的 1 小时）；显式配置时以配置为准（规则30：不夹紧，
/// 配 5 就是 5，配 0/负值走缺省）。与缓存有效期（24 小时缺省）分开算。
fn subscription_check_interval(config: &ConfigStore) -> (i32, &'static str) {
    let resolved = config.filter_update_interval();
    // 不再二次夹紧：`ConfigStore::filter_update_interval` 已把 0/负值归成缺省并标来源，
    // 配多少就是多少（规则30）。
    (resolved.hours, resolved.source.as_str())
}

/// 单条列表本轮是否到期（纯函数，便于单测）。
///
/// 三个条件全部满足才联网：①没在失败退避窗口内；②上次核对时间缺失或超过间隔；
/// ③调用方已确认它是启用中的列表。
fn sync_due(
    last_checked: Option<i64>,
    now: i64,
    min_interval_secs: i64,
    backoff_until: Option<i64>,
) -> bool {
    if let Some(until) = backoff_until {
        if now < until {
            return false;
        }
    }
    match last_checked {
        Some(checked) if now.saturating_sub(checked) < min_interval_secs => false,
        _ => true,
    }
}

/// 失败退避：第 n 次连续失败后，等多少秒再试（10 min 起、翻倍、上限 1 h）。
///
/// 为什么要有它：断网/被墙时，几十条列表若按 30 秒节拍反复重试，既浪费电量也刷日志；
/// 而缓存版规则始终在服务，晚一点重试没有代价。内存态，不写盘。
fn sync_backoff_delay_secs(failures: u32) -> i64 {
    let shift = failures.saturating_sub(1).min(3);
    (600i64 << shift).min(3600)
}

fn now_unix_secs() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    }
}

#[cfg(test)]
mod sync_tests {
    use super::{
        subscription_check_interval, sync_backoff_delay_secs, sync_due, App,
        SubscriptionSyncStatus, SYNC_CONCURRENCY, SYNC_FIRST_DELAY, SYNC_TICK,
    };

    /// 到期判定的三条边界：间隔内跳过、退避窗口跳过、从未核对过要核对。
    #[test]
    fn sync_due_respects_interval_and_backoff() {
        let now = 1_700_000_000;
        let hour = 3600;
        // 从没核对过 ⇒ 必须核对（这也是升级后第一轮会补跑的原因）。
        assert!(sync_due(None, now, hour, None));
        // 刚核对过 ⇒ 跳过（默认 2 小时内的第二轮不发请求）。
        assert!(!sync_due(Some(now - 60), now, hour, None));
        // 超过间隔 ⇒ 到期。
        assert!(sync_due(Some(now - hour - 1), now, hour, None));
        // 失败退避窗口内即使已过期也不打网络。
        assert!(!sync_due(Some(now - 3 * hour), now, hour, Some(now + 300)));
        // 退避到期后恢复。
        assert!(sync_due(Some(now - 3 * hour), now, hour, Some(now - 1)));
    }

    /// 用户令 m01156：缺省 **2 小时**核对一次；显式配置原样生效（规则30 不夹紧）。
    #[test]
    fn check_interval_defaults_to_two_hours_and_honours_config() {
        let dir = zen_core::test_support::unique_dir("sync-interval");
        let store = zen_core::config::ConfigStore::load_from(&dir).expect("load config");
        assert_eq!(subscription_check_interval(&store), (2, "default"));

        for hours in [1, 3, 24] {
            store
                .update(|c| {
                    c.filter.update_interval_hours = hours;
                    Ok(())
                })
                .expect("update interval");
            assert_eq!(
                subscription_check_interval(&store),
                (hours, "config"),
                "显式配置必须原样生效 hours={hours}"
            );
        }

        // 0/负值＝缺省（与 ConfigStore 的回落语义一致），不得变成 0 秒忙等。
        for bad in [0, -5] {
            store
                .update(|c| {
                    c.filter.update_interval_hours = bad;
                    Ok(())
                })
                .expect("update interval");
            assert_eq!(subscription_check_interval(&store), (2, "default"));
        }
    }

    /// 默认状态＝空闲：界面不等待任何核对轮（启动按钮的可用性与它无关）。
    #[test]
    fn sync_status_default_is_idle() {
        let status = SubscriptionSyncStatus::default();
        assert!(status.is_idle());
        assert_eq!(status.due + status.checked + status.updated + status.failed, 0);
    }

    /// 退避阶梯：10 min → 20 min → 40 min → 60 min（封顶），不会无限增长。
    #[test]
    fn backoff_ladder_is_bounded() {
        assert_eq!(sync_backoff_delay_secs(1), 600);
        assert_eq!(sync_backoff_delay_secs(2), 1200);
        assert_eq!(sync_backoff_delay_secs(3), 2400);
        assert_eq!(sync_backoff_delay_secs(4), 3600);
        assert_eq!(sync_backoff_delay_secs(u32::MAX), 3600);
        // 0 次失败没有意义，但不能算出负数/0 秒（否则退避失效、每轮重打）。
        assert_eq!(sync_backoff_delay_secs(0), 600);
    }

    /// 节拍常量是“秒级”，不能被误改成毫秒级（毫秒级会让几十条列表每 30ms 打一轮）。
    #[test]
    fn sync_tick_and_delay_are_seconds_scale() {
        assert_eq!(SYNC_TICK.as_secs(), 30);
        assert_eq!(SYNC_FIRST_DELAY.as_secs(), 6);
        assert!(SYNC_CONCURRENCY >= 1 && SYNC_CONCURRENCY <= 4);
    }

    #[test]
    fn sync_app_type_is_usable() {
        // 编译期守卫：`spawn_subscription_sync` 只依赖 `&Arc<App>`（不是 `&self`），
        // 保证它能在不持有 `App` 所有权的地方被调用（GUI 启动路径）。
        fn _takes_arc(app: &std::sync::Arc<App>) -> bool {
            let _ = app.sync_status();
            true
        }
    }
}
