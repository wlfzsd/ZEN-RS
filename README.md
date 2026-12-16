# ZEN-RS

**ZEN-RS**（旧称 Zen Plus RS / `zen-plus-rs`）是 [Zen](https://github.com/irbis-sh/zen-desktop) 的 **Rust 重写版**：
系统级代理广告拦截器与隐私防护工具。

- 本仓库：[`wlfzsd/ZEN-RS`](https://github.com/wlfzsd/ZEN-RS) ｜ Releases：[`wlfzsd/ZEN-RS/releases`](https://github.com/wlfzsd/ZEN-RS/releases)
- 上游：[`irbis-sh/zen-desktop`](https://github.com/irbis-sh/zen-desktop)（Go + Wails + WebView2，MIT）
- 本移植的 Go 基线：[`wlfzsd/zen-plus`](https://github.com/wlfzsd/zen-plus) v3.2.3（基于官方 Zen v0.25.1）；另跟踪官方 [`irbis-sh/zen-desktop`](https://github.com/irbis-sh/zen-desktop) v0.31.2 的修复与常量（已并入项见“已知限制”）

本项目把核心引擎、代理链路与界面移植到 Rust：**单进程运行，界面用 egui，不再依赖 WebView2/Edge**。
架构与数据流见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)；与官方 Zen 的源码审计、同语料基准和差距清单见
[`docs/COMPARISON_OFFICIAL.md`](docs/COMPARISON_OFFICIAL.md)。

## 它做什么

- 系统代理 / PAC 接管；按进程名、按路径规则的应用路由已有配置界面，但**代理侧尚未接入**（见“已知限制”）
- 基于过滤列表的广告与追踪拦截（ABP / uBlock 规则语义，含脚本注入、响应改写、内容类型规则）
- HTTPS 中间人解密（自签/共享 CA 管理，TLS ClientHello 指纹镜像；不会静默安装根证书）
- HTTP/2 入站与出站（SETTINGS、伪头与常规头顺序、优先级、1xx 中间响应等细节保真）
- 上游代理（http / https / socks5 / socks5h，单跳与鉴权）
- 订阅列表后台同步（条件请求 304 / HEAD 比对，内容不变不写正文；运行中不热替换规则，下次启动加载）
- 桌面界面：主页（请求日志卡片流）/ 过滤器 / 规则 / 设置；系统托盘、单实例、重启生效提示

## 构建（Windows）

要求：Windows 10/11 x64、VS2019 或 VS2022 的 MSVC Build Tools、Windows SDK 10、PowerShell 7（`pwsh`）、
Rust 工具链（本机实测 `rustc 1.100.1`，host `x86_64-pc-windows-msvc`）。

```powershell
cd <你的 ZEN-RS 仓库目录>
# 编译检查 / 全量测试 / 发布构建（必须走 build.ps1：它负责导入 MSVC + Windows SDK 环境）
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 check --workspace
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 test  --workspace --features zen-filter/real-rules
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 build --release
```

- 默认产物：`target\release\zen-plus-rs.exe`（`.cargo/config.toml` 的 `target-dir = "target"`）。
- **工作区路径含中文/非 ASCII 时**（VS 的 `cl.exe` 写调试记录会报 `D8050`）：先设纯 ASCII 的
  `$env:CARGO_TARGET_DIR = 'D:\zen-target'`（环境变量优先于 `.cargo/config.toml`）；此时产物在
  `D:\zen-target\release\zen-plus-rs.exe`，运行测试脚本时传 `-Exe` / `-Binary` 或设 `$env:ZEN_EXE`。
- 验证/性能脚本的默认被测对象是仓库内 `target\release\zen-plus-rs.exe`；用独立 target 时请显式传参。
- 依赖已 vendor 在 `third_party/`（fancy-regex / bit-set / bit-vec、h2 0.4.21、hyper 1.13.1），默认离线可构建。

## 运行

```powershell
.\target\release\zen-plus-rs.exe            # 正常启动（窗口；首次使用按界面提示安装/信任 CA）
.\target\release\zen-plus-rs.exe --start    # 启动并自动开启代理
.\target\release\zen-plus-rs.exe --headless --port 8899   # 只跑代理，不开窗口（脚本/服务场景）
.\target\release\zen-plus-rs.exe --version
```

- 配置目录与 Go 版一致：`%AppData%\Zen\config.json`，数据目录 `%LocalAppData%\Zen`；
  可用 `ZEN_PLUS_CONFIG_DIR` / `ZEN_PLUS_DATA_DIR` 覆盖（保留旧环境变量名以兼容）。
- CA 目录默认 `%LocalAppData%\Zen\ca`（`--ca-dir` 可覆盖）；`--install-ca` / `--uninstall-ca` / `--ca-status`
  管理根证书。**沙箱/测试实例禁止执行 `--install-ca`**（会污染当前用户根证书库）。
- 代理端口、PAC 端口、忽略的主机、上游代理保存后需重启代理生效（界面会提示）。
- `--headless` 不修改系统代理与根证书；`--start` 才会启用系统代理。

## 状态与验证（截至 2026-12-16）

| 项目 | 最近实测 | 说明 |
|---|---|---|
| 全量测试 | **1,290 passed / 0 failed / 21 ignored**（102 次测试运行／101 个目标，含 4 个 doc-tests） | 2026-12-16 18:22 集成分支（`integration/verified-20261216`）独立 target：`cargo test --release -p zen-core -p zen-rules -p zen-filter -p zen-net -p zen-gui --no-fail-fast`，退出码 0；另 `-p zen-filter --features real-rules` 复跑 209 passed / 0 failed / 2 ignored，退出码 0 |
| Release 构建 | **成功**：20,143,616 B，sha256 `ecca08ab…`（12-16 13:07 隔离 target 重建；集成分支未重新构建产品 exe） | `--version` / `--help` 退出码 0；仓库不提交二进制。当前运行中的 11:04 旧实例仍锁定旧 exe（`80749917…`），未被替换 |
| 真实配置规模 | 63 个订阅列表 / 12 启用，约 **87 万条规则**，稳态内存基线约 **650 MB** | 真实数据目录实测；该量级下短窗内存漂移不可测 |
| 2 小时双臂内存长稳 | `LEAK=PLATEAU`：A 臂 +0.2261、B 臂（空规则）+0.1478、净 **+0.0783 MB/h**（判据 ≤1） | 120 min × 121 点；`EmptyWorkingSet` 后 WS −98.4%、私有提交不回落（分配器保留）；**A 臂为 3,144 条规则沙箱，不是 87 万量级**；另一次 872,968 合成规则 2h 私有提交 +6.21 MB/h，未达 ≤1 MB/h 平台判据、根因未定位 |
| 30 分钟轻载长稳 | `SOAK=PASS` | 延迟无漂移；内存结论以上一条为准 |
| 八项验收（12-13 轮） | `ACCEPT=PASS-WITH-RISK`（对象为冻结 exe `FD79A4E4…`，非当前工作树/commit） | 系统代理/证书/托盘/界面/规则/冒烟/性能逐项记录；当前工作树的新 exe 未复跑八项验收，残余风险见验收记录 |
| 真实浏览器长测（12-13 轮） | `REALWORLD=PASS-WITH-RISK`（对象为 12-13 冻结 exe）：视频两臂均真播 ~355 s（黑屏 0、h2 错误 0） | 我方首帧 6.0 s（对照 3.8 s，超 5 s 判据）；googlevideo 失败率两臂同为 ~9.1%（非我方回归）；12-11 旧轮次判不通过；12-16 新构建未复跑真实浏览器整轮 |
| 官方同语料对比 | 引擎、内存、稳定性与源码差距见 [`docs/COMPARISON_OFFICIAL.md`](docs/COMPARISON_OFFICIAL.md) | 2026-12-16 独立复验 + 集成分支合并后对拍；口径、样本量、harness 形状与未测项以报告为准 |

### 已知限制与未测（如实列出，不作已通过）

- **87 万规则量级 + 24 h 稳态内存/长稳未测**；872,968 合成规则 2h 私有提交 +6.21 MB/h、未达平台判据且根因未定位；HTTPS 解密热态下的内存与延迟未测（测试子进程读不到 CurrentUser 根证书库，`os error 5`）。
- **真实浏览器整轮长测**仅 12-13 一轮 `PASS-WITH-RISK`；12-16 构建未复跑真实浏览器整轮。
- 上游代理：当前为**单跳**代理（http / https / socks5 / socks5h + Basic/RFC1929 鉴权），不支持多跳代理链（Go 基线同样单跳）；真实企业代理（NTLM/Kerberos）未覆盖；QUIC/ECH 未实现。
- **与官方 v0.31.2 / Go 基线的对齐范围**（2026-12-16 集成分支）：已并入非 UTF-8 响应改写（GBK/Shift_JIS/UTF-16/`<meta>` 嗅探）、拒收 `$~all`、导入配置后重启按需传 `--start`、extendedcss 运行时同步与 IIFE 包装、配置迁移（legacy 至 v0.27.0）与默认订阅 URL、更新基线常量（v0.31.2 / 发布页）。**未并入**：受信脚本并集（`trusted-*` 保持拒绝，待用户明确裁决）、链式空闲超时保持 30s（不升 180s）、列表下载走上游代理（G6，未并入）、PAC URL `?v=`（G8，仅部分）；iframe 文档注入与 Service Worker 导航暂缓（PO-3/PO-4）；`$jsonprune` AdGuard 方言、`$cookie` 目标域联动、DoH/CNAME、按应用路由、脚本库覆盖、自更新、hwkey 等缺口仍在；H4–H8、L1a 未做。逐项清单见对比报告。
- 按应用路由（路径/进程名单）**代理侧未接入**，界面会如实标注；更新源 `update.manifestUrl` 无 UI 入口。
- 界面有已知观感问题；语言下拉仅覆盖现有词表；订阅/规则/界面部分能力与官方 v0.31.2 的差距见对比报告。
- 验证脚本含会修改系统代理/根证书的真机用例，均内置快照与 `finally` 还原；**请勿在非隔离环境随意运行**。

## 与官方 Zen 的对比

完整报告：[`docs/COMPARISON_OFFICIAL.md`](docs/COMPARISON_OFFICIAL.md)（官方 v0.31.2 `16cbee0`；Rust 集成分支 `integration/verified-20261216`；
同语料 corpus-app11：11 个缓存文件 52,430,086 B / 33,303 个 URL；原始数据与复现方法在报告内）。

> 下列为 2026-12-16 **独立复验干净窗**（33k full_x 正向轮 R1，3 轮 99,909 样本，load 23–49；反向轮受编译风暴污染作废，bare 取 R2 clean 段正/反两轮）与**合并后短窗复测**（18:25–18:28，2 轮 ABBA）。绝对 µs 随窗口/负载漂移（官方 99.41→106.85 µs、base 331.9→347.59 µs），**结论看同窗相对 Δ**，不应当成稳定常数。

### 引擎匹配速度（对齐请求形状；3 轮 / 99,909 样本）

| 指标 | 官方 v0.31.2 引擎 | ZEN-RS 旧基线 `e445f3e` | ZEN-RS 集成分支（优化后） |
|---|---|---|---|
| 均值（干净窗 R1） | **106.85 µs**（99.4–107.5） | **347.59 µs**（331.9–354.4） | c4 101.50 µs；arch2 97.52 µs（**0.913×**）；合并后短窗 **90.35 µs**（**0.886×**） |
| p50 / p95 | 65.3 / 323.3 µs | 305.9 / 646.2 µs | c4 70.5 / 258.9；arch2 71.2 / 252.7；短窗 65.5 / 234.6 |
| 相对官方 | 1.00× | **3.25×**（3.25–3.30×） | c4 **0.950×**；arch2 **0.913×**；合并后短窗 **≈0.89×** |
| 裸 GET（bare，均值；p50 51.65） | 89.30 µs | 116.91 µs（1.31×） | c4 57.42；arch2 56.55；合并后短窗 **56.02 µs（0.629×）** |
| 装载 + finalize（11 文件 / 52.4 MB） | 684.9 ms（旧窗 607.2 + 77.8）；短窗 700–1,165 ms | **2,687 ms**（1,011.2 + 1,676.1；抖动 2,396–2,687） | **2,065 ms**（arch2；953.2 + 1,111.8）；合并后短窗 1,918–1,988 ms；**≤1,800 ms 未达** |

**条件**：同一 33,303 URL、各 3 轮 99,909 样本；两侧均为 `GET` + `Referer: https://example.com/` + `Sec-Fetch-Dest: script`
+ `Sec-Fetch-Site: cross-site` + 同 UA/Accept/Accept-Language（`$script` 与 `$third-party` 同时成立）、同语料同机、各自单进程；full_x 取 R1 正向轮（official→base→c1→…→arch2→cand），bare 取 R2 clean 段正/反两轮；双向 ABBA 见合并后短窗 2 轮。
**优化分解（同窗 R1）**：base 347.59 → c1 145.82（**−58.0%**，`$domain` 去分配 + 单遍早退）→ c2 144.17（mean −1.1%、p50 −5.4%，去重复 `matches_url`）→ c3 101.75（**−29.4%**，候选精确剔除）→ c4 101.50（p50 −6.0%，prefilter 优先）→ arch2 97.52（−71.9%，arena V2/零分配 domain 集/正则 intern/跨表暂存/A-fix）。
**口径**：单窗/单次测量，非稳定常数；绝对 µs 约 ±5–8% 窗口漂移；R1 正向顺序（base 先于优化臂）对后跑者不利；交叉核对（优化器独立窗）得 c4/官方 0.953×、base/官方 3.30×，与 R1 的 0.950×/3.25× 同向；**未做逐请求归因**（收益由 c1–c4/arch 提交逐级对照定位）。完整探针演进与源码指认见对比报告 §3.1–§3.2。

**判定一致性（同条件）**：blocked 5,559 vs 5,560（Rust 仅多 1 条 `translate.googleapis.com/element/log`）；改写/重定向 899 vs 901
（Rust 仅多 2 条 `ssl.p.jwpcdn.com/.../googima.js`）；官方项全部被 Rust 覆盖。合并后 9 档 33k/5k TSV 与 base **逐字节相同**（SHA-256 全同），规则数 864,775、parse_errors 2,389、dedup 101,198 不变。

### 引擎内存（同语料同机；独立复验）

| 指标 | 旧基线 `e445f3e` | 集成分支（arch2/A+C1+C2+B；合并后同值） | 目标与判读 |
|---|---|---|---|
| live heap（33k full_x） | 232.56 MB（221.8 MiB） | **210.50 MB（200.7 MiB）** | **−9.48%** |
| 每规则活堆 | 268.93 B/规则 | **243.42 B/规则** | **≤220 B 未达**（差 23.4 B）；eager 回放 265.8 B/规则 |
| 整进程 WS | 287.3–289.5 MB | 256.5–257.9 MB（短窗 256.7–261.9 MB） | **−10.1%～−10.7%** |
| 官方对照 | 官方 v0.31.2（867,567 条）：3 轮后 WS 408.3–410.1 MiB / 私有 441.6–443.5 MiB（独立复验 R1 窗；合并后短窗 clean_ab 实测 WS 404.9–407.1 / 私有 441.9–444.7 MiB）；`heap_alloc` 稳定 167.5 MiB（增长是 Go GC 堆目标扩张） | 同左 | 两侧口径/进程模型不同，不能简单说谁更省，不能据此判泄漏 |

内存目标 ≤220 B/规则 **未达**；F 线未合并、L/D1/E 未落地；eager 回放 265.8 B 为探针参考值、未独立重跑。

### 结论摘要

- **速度（主结论）**：旧基线对齐真实 Script + 第三方条件后匹配均值约为官方 **3.25×**（347.59 vs 106.85 µs）；并入 c1–c4 引擎优化与架构 A/C1/C2/B/A-fix 后，集成分支落到官方同档并略优：**c4 0.950×、arch2 0.913×、合并后短窗 ≈0.886×**（bare ≈ **0.63×**）。原 P0 匹配差距已关闭；绝对数随窗口漂移，结论用同窗相对 Δ。
- **装载/finalize**：base 2,687 ms → **2,065 ms**（−23%，base 抖动 2,396–2,687；合并后短窗 1,918–1,988 ms）；官方 684.9 ms（旧窗）/ 700–1,165 ms（短窗）；**目标 ≤1,800 ms 未达**；F 线未合并。
- **内存**：live heap 232.56→**210.50 MB（−9.48%）**、每规则 268.93→**243.42 B**（≤220 B **未达**）、WS **−10.1%～−10.7%**；eager 回放 265.8 B；L/D1/E 未落地。
- **稳定性**：引擎 99,909 次匹配两侧 0 错误。90s 代理 soak（8 并发、全阻断 HTTP 热路径）：官方 219,440 请求全 403（拦截页）、Rust 307,216 请求全 204（空响应），均 0 errors、无崩溃、自行退出、端口释放，首批流量后工作集进入平台（官方 399.2–399.5 MiB、Rust 312.6–312.7 MiB）。两侧拦截响应形态不同，**不是同条件吞吐对照；90s 也不能判泄漏**；soak 为 12-16 旧基线轮，集成分支未重跑。官方完整 GUI 未运行（`-start` 会装 CA、写系统代理），应用级长稳无同条件对照。Rust 历史：3,144 条沙箱 2h 净 +0.078 MB/h（平台），但 872,968 条 2h +6.21 MB/h 未达判据、根因未定位；真实浏览器 12-13 轮 `PASS-WITH-RISK`（对象为冻结 exe），当前树未复跑。
- **判定一致性**：同条件下 blocked 差 **1** 条（5,559 vs 5,560）、改写差 **2** 条（899 vs 901），均 Rust 更严；官方项全部覆盖。`parse_errors=2,389` 与这 3 条残留的因果未做规则级 trace（同形后决策基本一致，影响 ≤3 条或 0，但未证）。
- **对齐与剩余差距**：已并入字符集改写、`$~all` 拒绝、重启 `--start`、extendedcss/IIFE、迁移与默认 URL、更新常量、dup H1/H2/L1b/L1c/L2a/L3 与引擎/架构线；**未并入** trusted 脚本并集（保持拒绝，待用户裁决）、链式空闲 180s（保持 30s）、G6 列表下载走上游、G8 PAC `?v=`（部分）、PO-3 iframe/PO-4 SW（暂缓）、H4–H8/L1a 等。源码级剩余：zstd 8 MiB 窗口上限、zstd/brotli 解码器复用；`$jsonprune`、`$cookie` 目标域联动、DoH/CNAME、按应用路由、脚本库、自更新、hwkey 等缺口仍在。Rust 领先项：TLS + HTTP/2 双层指纹镜像、单跳上游代理、冻结无锁 arena 规则树、generic 分桶与 removeparam 反查、并行装载、单进程无 WebView2、不静默装 CA。逐条证据与优先级见对比报告。

## 项目结构

| 路径 | 内容 |
|---|---|
| `crates/zen-core` | 配置、路径、日志、统计、规则树数据结构、公共类型 |
| `crates/zen-rules` | 规则解析、去重、修饰符匹配、规则存储与索引 |
| `crates/zen-filter` | 过滤器列表装载、请求/响应处理（含非 UTF-8 响应字符集解码/重编码）、元素隐藏与脚本注入 |
| `crates/zen-net` | 代理服务器、TLS 镜像、h2 入站/出站、上游代理、证书管理、系统代理/PAC |
| `crates/zen-gui` | egui 桌面界面、托盘、单实例、动作分发 |
| `third_party/` | vendored 依赖（fancy-regex/bit-set/bit-vec、h2 0.4.21、hyper 1.13.1、encoding_rs 0.8.35；仅路径依赖） |
| `build.ps1` | MSVC/SDK 环境导入 + cargo 包装（测试摘要校验与构建互斥锁） |
| `scripts/` | 验收、冒烟、性能、长稳、网络回归、界面取证脚本 |
| `tests/verify_ca_fix.ps1` | CA 修复真机验收脚本（只按 SHA-1 指纹增删测试证书） |
| `测试素材/uidiff/` | Go 版 / Rust 版界面对照截图（18 张，归档于 2026-12-09） |

## 许可与归属

- 本仓库：[`wlfzsd/ZEN-RS`](https://github.com/wlfzsd/ZEN-RS)，MIT，见 [`LICENSE`](LICENSE)。
- 上游：[`irbis-sh/zen-desktop`](https://github.com/irbis-sh/zen-desktop)（MIT，Copyright (c) 2026 Irbis & Zen contributors）；
  本移植的 Go 基线为 [`wlfzsd/zen-plus`](https://github.com/wlfzsd/zen-plus) v3.2.3（基于官方 v0.25.1）。
- 规则语法与过滤器列表格式遵循 Adblock Plus / uBlock Origin 约定。
