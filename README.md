# ZEN-RS

**ZEN-RS**（旧称 Zen Plus RS / `zen-plus-rs`）是 [Zen](https://github.com/irbis-sh/zen-desktop) 的 **Rust 重写版**：
系统级代理广告拦截器与隐私防护工具。

- 本仓库：[`wlfzsd/ZEN-RS`](https://github.com/wlfzsd/ZEN-RS) ｜ Releases：[`wlfzsd/ZEN-RS/releases`](https://github.com/wlfzsd/ZEN-RS/releases)
- 上游：[`irbis-sh/zen-desktop`](https://github.com/irbis-sh/zen-desktop)（Go + Wails + WebView2，MIT）
- 本移植的 Go 基线：[`wlfzsd/zen-plus`](https://github.com/wlfzsd/zen-plus) v3.2.3（基于官方 Zen v0.25.1）

本项目把核心引擎、代理链路与界面移植到 Rust：**单进程运行，界面用 egui，不再依赖 WebView2/Edge**。
架构与数据流见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)；与官方 Zen 的源码审计、同语料基准和差距清单见
[`docs/COMPARISON_OFFICIAL.md`](docs/COMPARISON_OFFICIAL.md)。

## 它做什么

- 系统代理 / PAC 接管；按进程名、按路径规则的应用路由已有配置界面，但**代理侧尚未接入**（见“已知限制”）
- 基于过滤列表的广告与追踪拦截（ABP / uBlock 规则语义，含脚本注入、响应改写、内容类型规则）
- HTTPS 中间人解密（自签/共享 CA 管理，TLS ClientHello 指纹镜像；不会静默安装根证书）
- HTTP/2 入站与出站（SETTINGS、伪头与常规头顺序、优先级、1xx 中间响应等细节保真）
- 上游代理链（http / https / socks5 / socks5h，多跳与鉴权）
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
| 全量测试 | **1,225 passed / 0 failed / 21 ignored**（94 个测试套件） | 2026-12-16 12:59 清理后复跑本仓库工作树：`build.ps1 test --workspace --features zen-filter/real-rules`，退出码 0 |
| Release 构建 | **成功**：20,143,616 B，sha256 `ecca08ab…`（12-16 13:07 隔离 target 重建） | `--version` / `--help` 退出码 0；仓库不提交二进制。当前运行中的 11:04 旧实例仍锁定旧 exe（`80749917…`），未被替换 |
| 真实配置规模 | 63 个订阅列表 / 12 启用，约 **87 万条规则**，稳态内存基线约 **650 MB** | 真实数据目录实测；该量级下短窗内存漂移不可测 |
| 2 小时双臂内存长稳 | `LEAK=PLATEAU`：A 臂 +0.2261、B 臂（空规则）+0.1478、净 **+0.0783 MB/h**（判据 ≤1） | 120 min × 121 点；`EmptyWorkingSet` 后 WS −98.4%、私有提交不回落（分配器保留）；**A 臂为 3,144 条规则沙箱，不是 87 万量级**；另一次 872,968 合成规则 2h 私有提交 +6.21 MB/h，未达 ≤1 MB/h 平台判据、根因未定位 |
| 30 分钟轻载长稳 | `SOAK=PASS` | 延迟无漂移；内存结论以上一条为准 |
| 八项验收（12-13 轮） | `ACCEPT=PASS-WITH-RISK`（对象为冻结 exe `FD79A4E4…`，非当前工作树/commit） | 系统代理/证书/托盘/界面/规则/冒烟/性能逐项记录；当前工作树的新 exe 未复跑八项验收，残余风险见验收记录 |
| 真实浏览器长测（12-13 轮） | `REALWORLD=PASS-WITH-RISK`（对象为 12-13 冻结 exe）：视频两臂均真播 ~355 s（黑屏 0、h2 错误 0） | 我方首帧 6.0 s（对照 3.8 s，超 5 s 判据）；googlevideo 失败率两臂同为 ~9.1%（非我方回归）；12-11 旧轮次判不通过；12-16 新构建未复跑真实浏览器整轮 |
| 官方同语料对比 | 引擎、内存、稳定性与源码差距见 [`docs/COMPARISON_OFFICIAL.md`](docs/COMPARISON_OFFICIAL.md) | 2026-12-16 实测；口径、样本量、harness 形状与未测项以报告为准 |

### 已知限制与未测（如实列出，不作已通过）

- **87 万规则量级 + 24 h 稳态内存/长稳未测**；872,968 合成规则 2h 私有提交 +6.21 MB/h、未达平台判据且根因未定位；HTTPS 解密热态下的内存与延迟未测（测试子进程读不到 CurrentUser 根证书库，`os error 5`）。
- **真实浏览器整轮长测**仅 12-13 一轮 `PASS-WITH-RISK`；12-16 构建未复跑真实浏览器整轮。
- 上游代理剩余未覆盖：真实企业代理（NTLM/Kerberos）、5 跳以上、socks5h 单独作链尾、鉴权 × 4 跳；QUIC/ECH 未实现。
- 按应用路由（路径/进程名单）**代理侧未接入**，界面会如实标注；更新源 `update.manifestUrl` 无 UI 入口。
- 界面有已知观感问题；语言下拉仅覆盖现有词表；订阅/规则/界面部分能力与官方 v0.31.2 的差距见对比报告。
- 验证脚本含会修改系统代理/根证书的真机用例，均内置快照与 `finally` 还原；**请勿在非隔离环境随意运行**。

## 与官方 Zen 的对比

完整报告：[`docs/COMPARISON_OFFICIAL.md`](docs/COMPARISON_OFFICIAL.md)（官方 v0.31.2 `16cbee0`；Rust 当前树；
同语料 corpus-app11：11 个缓存文件 52,430,086 B / 33,303 个 URL；原始数据与复现方法在报告内）。

### 引擎匹配速度（对齐请求形状；3 轮 / 99,909 样本）

| 指标 | 官方 v0.31.2 引擎 | ZEN-RS（match-only） | 比值（Rust/官方） |
|---|---|---|---|
| 均值 | **102.39 µs** | **332.56 µs** | **3.25×** |
| p50 / p95 / p99 | **62.0** / **306.0** / **820.6 µs** | 288.6 / 678.8 / 未采集 | p50 4.65×；p95 2.22× |
| 吞吐 | **9,682 req/s**（实测） | ≈ 3,007 req/s（按均值折算） | 约 3.22× |
| 装载 + finalize（11 文件 / 52.4 MB） | **684.9 ms**（607.2 + 77.8） | **2,392.2 ms**（910.4 + 1,481.8） | 3.49×（finalize 19.1×） |

**条件**：同一 33,303 URL、各 3 轮 99,909 样本；两侧均为 `GET` + `Referer: https://example.com/` + `Sec-Fetch-Dest: script`
+ `Sec-Fetch-Site: cross-site` + 同 UA/Accept/Accept-Language（`$script` 与 `$third-party` 同时成立）、同语料同机、各自单进程。
单次顺序运行（非交替 A/B）；官方自身 r1→r3 波动 mean 90.06→102.39 µs（+13.7%），Rust 三次重复（跨 A/B 变体：323.95 / 334.96 / 332.56 µs，其中 323.95 含输入构造计时）；
**3.25× 远大于噪声，但属于单次顺序测量，精确倍数应带“约 3.2×”口径**。真实差异**未做逐请求归因**；候选方向：真实 Script 请求下
`$script`/`$third-party`/`$domain` 条件规则进入求值、host/domain 索引与候选集膨胀、分配/字符串开销，均待 profile。

> 条件未对齐的单臂基线：Rust 裸 GET（无 Referer/Fetch/UA、`req_type=Other`）112.57 µs；官方 no-site r3（带 script 头、无 `Sec-Fetch-Site`）98.46 µs。
> 两者请求形状不同，仅说明**未触发 `$script`/`$third-party` 条件规则时更快**，不能横向比较，也不用于速度结论。完整探针演进与源码指认见对比报告 §3.1。

**判定一致性（同条件）**：blocked 5,559 vs 5,560（Rust 仅多 1 条 `translate.googleapis.com/element/log`）；改写/重定向 899 vs 901
（Rust 仅多 2 条 `ssl.p.jwpcdn.com/.../googima.js`）；官方项全部被 Rust 覆盖。此前未对齐探针出现的 15/4 blocked 差是形状伪差异。

### 引擎内存（同语料同机；注意采样时刻）

| 时点 | 官方 v0.31.2（867,567 条） | ZEN-RS（864,775 条） |
|---|---|---|
| 装载完成（after load） | WS **264.9–270.4 MiB** / 私有 **299.4–305.2 MiB**；Go `heap_alloc` 167.5 MiB | 未单独采 after_load |
| 3 轮匹配后（99,909 请求） | WS **408.3–410.1 MiB** / 私有 **441.6–443.5 MiB**（峰值 WS 410.5）；`heap_alloc` 仍 **167.5 MiB** | WS **284.3–285.6 MiB** / 私有 **290.7–294.1 MiB**；live heap 221.8 MiB |
| 每规则（装载后 / 3 轮后） | WS 320–327 / 493–496 B；私有 362–369 / 534–536 B | 344.7–346.3 / 352.5–356.7 B（3 轮后） |

官方 3 轮后工作集上升来自 Go **GC 堆目标扩张**（`heap_alloc` 稳定 167.5 MiB、`total_alloc` 6.12 GB、约 53 次 GC），不是存活对象增长；
Rust 未单独采 after_load 与峰值。官方区间来自 cross-site r3 与 engine 两次采样（264.9/299.4→408.3/441.6 与 270.4/305.2→410.1/443.5）；
Rust 3 轮后区间来自 cross-site（284.3/290.7）与此前采样（285.6/294.1）。两侧进程模型与采样时刻不同，不能简单说“谁更省”或据此判泄漏。

### 结论摘要

- **速度（主结论）**：对齐真实 Script + 第三方请求条件后，Rust 匹配均值约为官方 **3.25×**、p50 **4.65×**、p95 **2.22×**、吞吐约 **1/3.2**
  （332.56 vs 102.39 µs）；**装载 + finalize 3.49×**（2.39 s vs 0.68 s，差距集中在 finalize 1.48 s vs 77.8 ms）。裸 GET 的 112.57 µs
  是空条件基线，不能当速度结论。3.25× 差距未归因，但已足以定为第一优化入口（真实网页子资源主流量）。
- **内存**：两侧同量级。装载完成时官方 WS 264.9–270.4 / 私有 299.4–305.2 MiB；3 轮后官方 WS 408.3–410.1 / 私有 441.6–443.5 MiB
  （`heap_alloc` 稳定，增长是 Go GC 堆目标扩张），Rust 3 轮后 WS 284.3–285.6 / 私有 290.7–294.1 MiB。不能简单说谁更省，更不能据此判泄漏。
- **稳定性**：引擎 99,909 次匹配两侧均 0 错误。90s 代理 soak（8 并发、全阻断 HTTP 热路径）：官方 219,440 请求全 403（拦截页）、
  Rust 307,216 请求全 204（空响应），均 0 errors、无崩溃、自行退出、端口释放，首批流量后工作集进入平台（官方 399.2–399.5 MiB、
  Rust 312.6–312.7 MiB）。两侧拦截响应形态不同，**不是同条件吞吐对照；90s 也不能判泄漏**。官方完整 GUI 未运行
  （`-start` 会装 CA、写系统代理），应用级长稳无同条件对照。Rust 历史：3,144 条沙箱 2h 净 +0.078 MB/h（平台），但 872,968 条
  2h +6.21 MB/h 未达判据、根因未定位；真实浏览器 12-13 轮 `PASS-WITH-RISK`（对象为冻结 exe），当前树未复跑。
- **判定一致性**：同条件下 blocked 差 **1** 条（5,559 vs 5,560）、改写差 **2** 条（899 vs 901），均 Rust 更严；官方项全部覆盖。
  `parse_errors=2,389` 与这 3 条残留的因果未做规则级 trace（同形后决策基本一致，影响 ≤3 条或 0，但未证）。
- **优化到位/未到位**：实测 P0 = 真实 Script/第三方匹配路径慢约 3.25×、装载/finalize 慢约 3.5×；源码级 P1 是 `$domain`/`$method`
  每次检查分配（G1）、zstd 8 MiB 窗口上限（G2，安全）、zstd/brotli 解码器复用（G3）、非 UTF-8 页面改写（G4，正确性）；另有
  DoH/CNAME、按应用路由、脚本库、自更新、Service Worker 注入等功能差距。官方 master 的 G6–G9 需先验证 Rust 是否已等价再决定。
  Rust 领先项：TLS + HTTP/2 双层指纹镜像、上游代理链、冻结无锁 arena 规则树、generic 分桶与 removeparam 反查、并行装载、
  单进程无 WebView2、不静默装 CA。逐条证据与优先级见对比报告。

## 项目结构

| 路径 | 内容 |
|---|---|
| `crates/zen-core` | 配置、路径、日志、统计、规则树数据结构、公共类型 |
| `crates/zen-rules` | 规则解析、去重、修饰符匹配、规则存储与索引 |
| `crates/zen-filter` | 过滤器列表装载、请求/响应处理、元素隐藏与脚本注入 |
| `crates/zen-net` | 代理服务器、TLS 镜像、h2 入站/出站、上游链、证书管理、系统代理/PAC |
| `crates/zen-gui` | egui 桌面界面、托盘、单实例、动作分发 |
| `third_party/` | vendored 依赖（fancy-regex/bit-set/bit-vec、h2 0.4.21、hyper 1.13.1；仅路径依赖） |
| `build.ps1` | MSVC/SDK 环境导入 + cargo 包装（测试摘要校验与构建互斥锁） |
| `scripts/` | 验收、冒烟、性能、长稳、网络回归、界面取证脚本 |
| `tests/verify_ca_fix.ps1` | CA 修复真机验收脚本（只按 SHA-1 指纹增删测试证书） |
| `测试素材/uidiff/` | Go 版 / Rust 版界面对照截图（18 张，归档于 2026-12-09） |

## 许可与归属

- 本仓库：[`wlfzsd/ZEN-RS`](https://github.com/wlfzsd/ZEN-RS)，MIT，见 [`LICENSE`](LICENSE)。
- 上游：[`irbis-sh/zen-desktop`](https://github.com/irbis-sh/zen-desktop)（MIT，Copyright (c) 2026 Irbis & Zen contributors）；
  本移植的 Go 基线为 [`wlfzsd/zen-plus`](https://github.com/wlfzsd/zen-plus) v3.2.3（基于官方 v0.25.1）。
- 规则语法与过滤器列表格式遵循 Adblock Plus / uBlock Origin 约定。
