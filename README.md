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

## 下载（GitHub Releases）

最新成品 exe 发布在 [Releases](https://github.com/wlfzsd/ZEN-RS/releases)；每个版本同时上传 `zen-plus-rs-v<版本>-windows-x64.exe` 与 `SHA256SUMS.txt`，更新内容见 Release 说明与 [`CHANGELOG.md`](CHANGELOG.md)（发布流程见 [`docs/RELEASE_PROCESS.md`](docs/RELEASE_PROCESS.md)）。当前最新为 **v0.4.1**（2026-12-17；在 v0.4.0 基础上修复托盘点击/菜单「显示窗口」恢复并前置窗口 + 新增 `--debug-instance` 调试实例模式 + O2-only `apply_badfilters` 并行只读扫描（默认开启、`ZEN_BADFILTER_PARALLEL=0` 可回退串行；不改变规则/裁决/计数）；v0.4.0 内容：在 v0.3.0 基础上并入 i18n 12 语种全 UI、selfupdate 自更新（检查+下载+SHA-256 校验+暂存，不自动安装）、m00900 HEAD-abort、文档修复；**仍不含** E1 raw v2/v3、O1a/其余 load-opt、leaf_off、P1-a、B05、tree-alt/raw-alt）；v0.4.0 / v0.3.0 / v0.2.0 资产保留供回退。未合入/待裁决候选与各项限制见 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md) 与 `CHANGELOG.md` 的 v0.4.1 / v0.4.0 节。

| 版本 | 资产 | 大小 | SHA256 |
|---|---|---|---|
| **v0.4.1**（2026-12-17，当前） | `zen-plus-rs-v0.4.1-windows-x64.exe` | 21,413,376 | `9e5c1ac2d0328b9b87f4f70ea1d28f3e07edf71b8a16c1551aa132d0c6729e41` |
| v0.4.0（2026-12-17，回退用） | `zen-plus-rs-v0.4.0-windows-x64.exe` | 21,363,200 字节（约 20.4 MiB） | `05023f7f1edd402498ecebe8bc4d29fec9558c06b024f595dd04ad3c6dd01618` |
| v0.3.0（2026-12-17，回退用） | `zen-plus-rs-v0.3.0-windows-x64.exe` | 20,578,816 字节（约 19.6 MiB） | `d71746c42b128890317b8640b707aeae7b0d659fdf49e83e628b638d1f1b26f7` |
| v0.2.0（2026-12-17，首个 Release） | `zen-plus-rs-v0.2.0-windows-x64.exe` | 20,359,680 字节（约 19.4 MiB） | `3aa8af1dd415915bb55d6e731fc0886bfb1a00b251fa73f7bbe190096ad8bb97` |

- 校验：下载后把 exe 与 `SHA256SUMS.txt` 放同一目录，`Get-FileHash -Algorithm SHA256 .\zen-plus-rs-v0.4.1-windows-x64.exe` 对照（或 `certutil -hashfile ... SHA256`）。
- 安装 / 升级：**先退出正在运行的 ZEN-RS**，把新 exe 放到你惯用的目录（可保留旧 exe 改名备份，如 `zen-plus-rs-old.exe`），再启动新 exe。程序不写系统级安装项、不自带安装器；配置 / 数据目录沿用 `%AppData%\Zen`、`%LocalAppData%\Zen`（`ZEN_PLUS_CONFIG_DIR` / `ZEN_PLUS_DATA_DIR` 可覆盖）。
- 回退：退出新实例，重新打开保留的旧 exe 即可；配置与数据目录兼容。
- 开机自启：`--autostart on|off|status`（写 HKCU Run 的 `Zen` 值）。**自更新（v0.4.0 起）**：检查更新已内置；`Automatic` 时自动下载 + SHA-256 校验 + 暂存（默认 `Prompt` 只提示不下载），**不自动安装/替换/重启**，仍按上面的方式手动替换 exe；风险与限制见 `CHANGELOG.md` v0.4.0 与 [`docs/SELFUPDATE.md`](docs/SELFUPDATE.md)。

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
.\target\release\zen-plus-rs.exe --debug-instance --data-dir E:\ZenDebug --port 0   # 隔离调试实例（跳过单实例互斥，可与正式实例并存）
.\target\release\zen-plus-rs.exe --version
```

- 配置目录与 Go 版一致：`%AppData%\Zen\config.json`，数据目录 `%LocalAppData%\Zen`；
  可用 `ZEN_PLUS_CONFIG_DIR` / `ZEN_PLUS_DATA_DIR` 覆盖（保留旧环境变量名以兼容）。
- CA 目录默认 `%LocalAppData%\Zen\ca`（`--ca-dir` 可覆盖）；`--install-ca` / `--uninstall-ca` / `--ca-status`
  管理根证书。**沙箱/测试实例禁止执行 `--install-ca`**（会污染当前用户根证书库）。
- 代理端口、PAC 端口、忽略的主机、上游代理保存后需重启代理生效（界面会提示）。
- `--headless` 不修改系统代理与根证书；`--start` 才会启用系统代理。
- **托盘与窗口**：左键点托盘图标或菜单「显示窗口」会恢复被最小化、从托盘隐藏或被其他窗口遮挡的窗口并带到前台（不永久置顶，结束后不带 `WS_EX_TOPMOST`）；X 关闭仍是隐藏到托盘，菜单「隐藏窗口」/退出语义不变。
- **`--debug-instance`（v0.4.1 起）**：调试实例模式，归 GUI 模式（不额外弹控制台，但 `--help` 列出）。跳过单实例互斥，绝不调用 `notify_running_instance()`，不唤醒/不激活/不弹起正在运行的正式实例，可与其他实例并存；启动日志写一行「调试模式：…」。仅用于隔离测试，建议搭配独立 `--data-dir <目录>`（必要时 `--port 0`）；**`--data-dir` 只隔离数据目录，不隔离 config/CA**（配置默认 `%AppData%\Zen`、CA 默认 `%LocalAppData%\Zen\ca`）——隔离测试请另配 `ZEN_PLUS_CONFIG_DIR=<独立目录>` 与 `--ca-dir <独立目录>`，勿用默认用户 config/CA/根证书。无该旗标时普通模式的单实例唤醒行为不变。另有仅调试用的环境变量 `ZEN_DEBUG_TRAY_SELFTEST=1`（仅 `--debug-instance` 下生效）：启动约 2 s 后自动执行托盘显示自测（最小化→显示→隐藏→显示），结果以 `ZEN_TRAY_SELFTEST result=PASS|FAIL` 写入日志；普通实例忽略该变量。**自测依赖桌面允许前台切换才可能 PASS**（强前台锁环境会 `FAIL`，但窗口可见/恢复通常已成功）；正式确认请人工实点一次托盘图标。

## 状态与验证（截至 2026-12-17，v0.4.1 发布）

| 项目 | 最近实测 | 说明 |
|---|---|---|
| 夜间 6 项组合 | **`615 passed / 0 failed / 17 ignored`**（`zen-rules` + `zen-filter` 64 个 target；`7b10d57`） | S4 独立复验 PASS-WITH-RISK / 0 blocker（`final\night_integration_20261217\INTEGRATION_S4_VERDICT.md`）；7 形状 parity 全 PASS（请求 3 形状 TSV/verdict/detail 同 base、响应 4 形状 APPLIED diff=0）；详见 CHANGELOG v0.3.0 |
| v0.4.0 合并树（i18n + selfupdate + HEAD-abort + docs） | `cargo check --workspace --tests` EXIT=0（80.8 s；最终 HEAD 增量 4.0 s EXIT=0）；最终 HEAD `-p zen-gui` **136 passed / 0 failed**（130+6，2 test result；67.7 s）；合并树 `zen-core --lib update` 21/0、`zen-net --lib selfupdate` 17/0、`update_check_config` 6/0、`zen-net --lib` **321 passed / 0 failed / 2 ignored**（含 `head_abort_tests` 6/6）、`proxy_smoke_test` 3/0、`mitm_alpn_test` 13/0；`ALL_OK=True`；**未跑** `build.ps1 test --workspace` 与 real-rules E2E（时间窗） | 本轮合并树实测（隔离 target `E:\zen-target-release-v0.4.0`；日志 `final\release_v0.4.0\logs\`）；i18n 独立 S4 `I18N_S4_INDEPENDENT.md`（对象 `5cd3cb3`：PASS-WITH-RISK / 0 blocker；第二轮 `4575418` 增量后最终 HEAD 130+6）；selfupdate 独立 S4 `SELFUPDATE_S4_INDEPENDENT.md`（PASS-WITH-RISK / 0 blocker）；HEAD-abort 独立 S4 `HEAD_ABORT_S4_INDEPENDENT.md`（PASS-WITH-RISK / 0 blocker；304/0/2、3、13、13 CASE 探针 `PROBE=PASS`；合入条件：notes 披露 h1 复用连接仍 204 与通用站点 no-cors HEAD 行为变化——已披露）；**不改规则引擎/判定**，未重跑 33k 对拍/ABBA/内存 |
| v0.4.1 补丁（托盘显示 + `--debug-instance` + O2-only 并行 badfilter） | 最终合并树（含 O2）：`cargo check --workspace --tests` EXIT=0（9 s 增量；tray-only 树 42.8 s）；`-p zen-rules` release **389 passed / 0 failed / 15 ignored**（204.3 s，38 个 test-result）；`-p zen-filter --features real-rules --lib` **48 passed / 0 failed / 1 ignored**（32 s）；`-p zen-gui` release **137 passed + 6 passed / 0 failed**（89.9 s；tray-only 树 185.1 s）；独立 S4：`S4_TRAY_DEBUG_VERIFY.md`（`edb497f`）与 `S4_LOADOPT_SAFE_VERIFY.md`（O2 `4c04bac`：582 passed/0 failed/16 ignored；finalize −3.9%～−8.9%、33k 语义全等）均 PASS-WITH-RISK / 0 blocker；**点击托盘后取得前台需用户实点确认** | 本轮合并树实测（隔离 target `E:\zen-target-release-v0.4.1`；日志 `final\v0.4.1\logs\o2_*.log`、`final\v0.4.1\logs\validation_summary.txt`）；`zen-gui` 137+6 含新增托盘/CLI 单测；O2 仅改 `zen-rules/src/networkrules.rs`（+130/−13，只读扫描并行、原序提交；`ZEN_BADFILTER_PARALLEL=0` 回退）；未改规则/裁决/计数 |
| 全量测试 | **F 基线独立实测：1,293 passed / 0 failed / 21 ignored**（103 次 test result／102 个目标；`publish_seen_semantics` 自复跑 1 次 7+1）；**T1 组合树独立复验实测：1,315 passed / 0 failed / 21 ignored**（106 次 test result／104 个目标；zen-rules 368/0/15） | F：2026-12-16 20:36–20:43 `integration/verified-20261216` 独立 target `cargo test --release --workspace --no-fail-fast`（5 crates）退出码 0；分 crate：zen-core 7 次/167、zen-rules 38/346、zen-filter 21/209、zen-net 35/446、zen-gui 2/125；另 `-p zen-filter --features real-rules` 复跑 209 passed / 0 failed / 2 ignored（22 次运行），退出码 0。T1 集成分支（flat-first + `$cookie` 精确名索引）新增 `flat_first_visibility`（8 主测试 + 1 嵌套 legacy 子进程）、`cookie_index_test`（11）与 `cookie.rs` 单测 2；T1 组合树全量独立复验已通过（PASS-WITH-RISK，delta 范围；包级 zen-filter 209 passed / 0 failed / 2 ignored 取自同一正确 workspace 轮；另在 T1-only 洁净 target 复跑独立 `-p zen-filter --features real-rules`：EXIT 0、22 段、209 passed / 0 failed / 2 ignored（23:51 E0599 系错误 cwd 遗留 target 污染，非产品失败，已关闭））；**32B Rule（`6d24403`）独立复验：`393+121` 测试通过（0 failed）、11 形状 parity 逐字节同、四形状无一致回退（放宽窗 preliminary）**，见 `final\mem_round3_20261217\32B_FINAL_VERIFY.md` |
| Release 构建（v0.4.1，当前） | **v0.4.1 实测**：21,413,376 字节，sha256 `9e5c1ac2d0328b9b87f4f70ea1d28f3e07edf71b8a16c1551aa132d0c6729e41`（2026-12-17 17:18 隔离 target `E:\zen-target-release-v0.4.1` 构建，`build.ps1 build --release` 退出码 0、3.1 s（up-to-date；exe 已由同 target 的测试构建阶段于 17:18:06 产出）；构建日志 `final\v0.4.1\logs\build.log`） | `--version` → `zen-plus-rs 0.4.1`（退出码 0）；`--help` 退出码 0 且含 `--debug-instance`；未知参数退出码 2（`参数错误：未知参数：…`）；`--debug-instance --version/--help` 隔离执行（不弹黑窗、不启动 GUI 常驻）；已上传 Release 资产；**不覆盖**运行中的 v0.4.0 实例（PID 79204）与 `zen-plus-rs-v0.4.0.exe`、`zen-plus-rs-v0.3.0.exe`；v0.4.0/v0.3.0 行保留供回退 |
| Release 构建（v0.4.0，历史） | **v0.4.0 实测**：`21,363,200` 字节，sha256 `05023f7f1edd402498ecebe8bc4d29fec9558c06b024f595dd04ad3c6dd01618`（2026-12-17 15:32:46 隔离 target `E:\zen-target-release-v0.4.0` 构建，含 i18n 第二轮 `4575418`；`build.ps1 build --release` 退出码 0，复跑 1.9 s 确认 up-to-date；构建日志 `final\release_v0.4.0\logs\final_build2.log`） | `--version` → `zen-plus-rs 0.4.0`（退出码 0）；`--help` 退出码 0、输出 2,226 B 与上一版逐字节相同；未知参数退出码 2（`参数错误：未知参数：…`）；已上传 Release 资产并下载复验；仓库不提交二进制；**不覆盖**运行中的 v0.3.0 实例（PID 36744）与 `E:\zen-target\release\zen-plus-rs-v0.3.0.exe`；v0.3.0 行保留供回退 |
| Release 构建（v0.3.0，历史） | **v0.3.0 实测**：20,578,816 B，sha256 `d71746c42b128890317b8640b707aeae7b0d659fdf49e83e628b638d1f1b26f7`（2026-12-17 13:34–13:36 隔离 target `E:\zen-target-release-v0.3.0-final` 构建，`build.ps1 build --release` 退出码 0、122 s；代码/构建对象 `6d24403` = `b937747` + 32B `fc4e1e6`/`6d24403`；发布提交/tag/master = `b5e8464`，仅在其上加发布文档） | `--version` → `zen-plus-rs 0.3.0`（退出码 0）；`--help` 退出码 0、输出 2,226 B 与上一版逐字节相同；未知参数退出码 2（`参数错误：未知参数：…`）；已上传 Release 资产并下载复验（见上"下载"）。仓库不提交二进制；构建/冒烟产物名 `zen-plus-rs-v0.3.0-windows-x64.exe`，构建前旧实例（PID 12248）已由 Lead 于 13:30:56 停止，旧 exe 备份于 `final\release_v0.3.0\backup\zen-plus-rs-v0.3.0.old.exe`（sha256 `924867fc…20c2`）；**发布时点（13:58）未启动常驻实例**；发布后 14:07:39 另有新 exe 实例运行（PID 36744，非发布轮动作） |
| 真实配置规模 | 63 个订阅列表 / 12 启用，约 **87 万条规则**，稳态内存基线约 **650 MB** | 真实数据目录实测；该量级下短窗内存漂移不可测 |
| 2 小时双臂内存长稳 | `LEAK=PLATEAU`：A 臂 +0.2261、B 臂（空规则）+0.1478、净 **+0.0783 MB/h**（判据 ≤1） | 120 min × 121 点；`EmptyWorkingSet` 后 WS −98.4%、私有提交不回落（分配器保留）；**A 臂为 3,144 条规则沙箱，不是 87 万量级**；另一次 872,968 合成规则 2h 私有提交 +6.21 MB/h，未达 ≤1 MB/h 平台判据、根因未定位 |
| 30 分钟轻载长稳 | `SOAK=PASS` | 延迟无漂移；内存结论以上一条为准 |
| 八项验收（12-13 轮） | `ACCEPT=PASS-WITH-RISK`（对象为冻结 exe `FD79A4E4…`，非当前工作树/commit） | 系统代理/证书/托盘/界面/规则/冒烟/性能逐项记录；当前工作树的新 exe 未复跑八项验收，残余风险见验收记录 |
| 真实浏览器长测（12-13 轮） | `REALWORLD=PASS-WITH-RISK`（对象为 12-13 冻结 exe）：视频两臂均真播 ~355 s（黑屏 0、h2 错误 0） | 我方首帧 6.0 s（对照 3.8 s，超 5 s 判据）；googlevideo 失败率两臂同为 ~9.1%（非我方回归）；12-11 旧轮次判不通过；12-16 新构建未复跑真实浏览器整轮 |
| 官方同语料对比 | 引擎、内存、稳定性与源码差距见 [`docs/COMPARISON_OFFICIAL.md`](docs/COMPARISON_OFFICIAL.md)；**v0.3.0 最新口径见其 §0** | **v0.3.0**：33k full_x 均值 70.19 µs（base 82.60，−15.0%；S4 独立 −12.01%）；finalize 832.2→391.1 ms（−53.0%）、total 1,747.6→1,280.1 ms（−26.7%）；32B live heap 210.58→203.84 MB、243.51→235.72 B/规则；≤220 B 未达；app 层 OS 内存差在噪声内。夜间 ABBA 为单 quad、n=2/臂方向性证据（28/28 strict），32B 延迟为放宽窗 preliminary（n=4/臂）。历史 12-16 独立复验、T1 组合树 9 档/21 案对拍与 `$cookie` 精确名索引 21/21 案/74 探针保留在报告 §1–§8（历史窗口，不与 v0.3.0 跨窗相加相减） |

### 已知限制与未测（如实列出，不作已通过）

- **87 万规则量级 + 24 h 稳态内存/长稳未测**；872,968 合成规则 2h 私有提交 +6.21 MB/h、未达平台判据且根因未定位；HTTPS 解密热态下的内存与延迟未测（测试子进程读不到 CurrentUser 根证书库，`os error 5`）。
- **真实浏览器整轮长测**仅 12-13 一轮 `PASS-WITH-RISK`；12-16 构建未复跑真实浏览器整轮。
- 上游代理：当前为**单跳**代理（http / https / socks5 / socks5h + Basic/RFC1929 鉴权），不支持多跳代理链（Go 基线同样单跳）；真实企业代理（NTLM/Kerberos）未覆盖；QUIC/ECH 未实现。
- **与官方 v0.31.2 / Go 基线的对齐范围**（2026-12-16 T1 集成分支）：已并入非 UTF-8 响应改写（GBK/Shift_JIS/UTF-16/`<meta>` 嗅探）、拒收 `$~all`、导入配置后重启按需传 `--start`、extendedcss 运行时同步与 IIFE 包装、配置迁移（legacy 至 v0.27.0）与默认订阅 URL、更新基线常量（v0.31.2 / 发布页）、dup H1/H2/L1b/L1c/L2a/L3、引擎 c1–c4 + 架构 A/C1/C2/B/A-fix + F（lazy freeze 剪枝，finalize −20%）、flat-first（扁平装载 + 树延迟一次建 + flat 扫描/coverage 单遍）、`$cookie` 精确名反查索引（ZEN_COOKIE_INDEX，4096 条上限，超限回退）、Rule 40B→32B 布局压缩（`fc4e1e6` + R1 `6d24403`；live heap −6.74 MB / −7.80 B/条，见 CHANGELOG v0.3.0）。**未并入**：受信脚本并集（`trusted-*` 保持拒绝，待用户明确裁决）、链式空闲超时保持 30s（不升 180s）、列表下载走上游代理（G6，未并入）、PAC URL `?v=`（G8，仅部分）；iframe 文档注入与 Service Worker 导航暂缓（PO-3/PO-4）；`$jsonprune` AdGuard 方言、`$cookie` 目标域联动、DoH/CNAME、按应用路由等缺口仍在；E1 未合、1b-B 待评估（flat-first 与 `$cookie` 精确名索引已并入 T1）；**v0.4.0 已并入** i18n 12 语种全 UI、selfupdate（检查+下载+SHA-256 校验+暂存，不自动安装）、m00900 HEAD-abort、文档修复与版本 0.4.0（不改规则引擎/判定）；P1-a 树列压缩 step16 未合（内存 −10.32 MB 但请求 mean/p50/p95/p99 约 +11–14%，默认不合入；32B＋P1-a 组合 live −17.06 MB 仅数据点）；H4–H8、L1a 未做。**未合入/待裁决候选 2026-12-17 快照**：**v0.4.1 已并入 O2-only（`4c04bac`：`apply_badfilters` 并行只读扫描，default-on，`ZEN_BADFILTER_PARALLEL=0` 回退；finalize 约 −4%～−11%；O1a/`cb7ca87` 与旧 `opt/load-20261217` 其余部分未合入）**；仍未合入：E1 raw v2/v3、leaf_off、P1-a、B05、tree-alt/raw-alt 等逐项见 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)。逐项清单见对比报告。
- 按应用路由（路径/进程名单）**代理侧未接入**，界面会如实标注。
- **自更新（v0.4.0 起）**：已接入 GitHub Releases 检查 + `Automatic` 自动下载 + SHA-256 校验 + 暂存（`docs/SELFUPDATE.md`）；默认 `Prompt` 启动约 10 s 后后台 GET GitHub、只提示不下载；**不自动安装/替换/重启**（仍按上"下载（GitHub Releases）"手动替换 exe）；更新 HTTP 不走系统代理/环境变量/应用上游代理；无 x64 资产时回退任意非校验 `.exe`、重定向允许降级到 http、预发布版本比较忽略后缀等风险见 `CHANGELOG.md` v0.4.0。
- **HEAD-abort（m00900）**：h1 仅连接首请求断，复用连接后续不透明 HEAD 仍 204（测试站复用预热连接可能假阴性）；通用站点任意被拦 URL 的 `no-cors` HEAD 且为新连接首请求（h2 任意流，含 `Sec-Fetch-Dest=document`）由 204 变为网络错误；`Sec-Fetch-Mode` 大小写敏感；MITM/h2 无运行时探针；真机 Chrome 未复测（S4 PASS-WITH-RISK/0 blocker，13 CASE 探针 PASS；取舍已在 CHANGELOG v0.4.0 披露）。
- **托盘显示/前台（v0.4.1）**：左键点托盘图标或菜单「显示窗口」/唤醒会恢复被最小化、隐藏或被遮挡的窗口并尝试带到前台；不永久置顶（结束无 `WS_EX_TOPMOST`）。**恢复可见已独立验证；“点击托盘后取得前台”在 S4 当前桌面被 Windows 前台锁（Chrome 活跃占前台）挡住、未独立确认 → 升级后请实点一次托盘图标确认**；若其他应用正活跃/全屏占前台，系统可能只允许恢复显示 + 任务栏闪烁而拒绝抢前台。`--debug-instance` 跳过单实例互斥、不激活已有实例；**`--data-dir` 只隔离数据目录，配置/CA 需另配 `ZEN_PLUS_CONFIG_DIR`/`--ca-dir`**；`ZEN_DEBUG_TRAY_SELFTEST=1` 仅调试实例生效、强前台锁下可能 `FAIL`（判据叠加 foreground）。
- **O2-only 并行 badfilter（v0.4.1）**：只改 `zen-rules/src/networkrules.rs` 的 `apply_badfilters` 只读扫描（规则数 ≥ 8192 时 `std::thread::scope` 按 chunk 并行、按原索引顺序收集提交；原始串行路径仍是 `ZEN_BADFILTER_PARALLEL=0` 的回退）；不改变规则集/裁决/计数/TSV（33k 语义全等），仅收尾时间收益（finalize −3.9%～−8.9% 实现方口径 / bench 初步 −9%～−11%）；热路径无稳定回退（`r4_o2b` bare_x 干净行 mean +1.3%、p99 略高，Lead 判在“负面不大”口径内）；未测 87 万规则/长稳/33k 以外规模；O1a（零拷贝 scan）未含。
- **32B Rule 的边界与延迟证据**：2GiB 规则上限、>125 来源 filter spill、1MiB 级真实规则回退仅合成单测/静态审阅覆盖（33k 语料实测零回退、零 spill）；延迟为放宽窗 preliminary（CPU 34–63%、n=4/臂方向级），无严格安静窗；app 层 OS 内存差在噪声内（不得宣称省 2.7/6.4 MiB）。
- 界面有已知观感问题；**v0.4.0 起语言下拉 12 语种**（`crates/zen-gui/src/i18n.rs` + `locales/*.json`；官方 162 key 之外的新增文案 10 语种回退英文、zh-TW 回退简体；外围非界面中文 160 条（64 条未接线）不随语言切换（CLI/托盘/字体告警/Mock 错误串）；`zen-net` 原始中文错误串、Windows 本地化错误串仍可能经 toast 显示中文；未做真实 GUI 截图复验，见 `docs/I18N.md`）；订阅/规则/界面部分能力与官方 v0.31.2 的差距见对比报告。
- 验证脚本含会修改系统代理/根证书的真机用例，均内置快照与 `finally` 还原；**请勿在非隔离环境随意运行**。

## 与官方 Zen 的对比

完整报告：[`docs/COMPARISON_OFFICIAL.md`](docs/COMPARISON_OFFICIAL.md)（官方 v0.31.2 `16cbee0`；**v0.3.0 最新性能口径见该报告 §0（v0.4.0 未改引擎/规则、未重跑基准）**；历史 T1/F 集成分支 `integration/next-20261217`、`integration/verified-20261216` 保留在报告 §1–§8 并标注为历史）。
同语料 corpus-app11：11 个缓存文件 52,430,086 B / 33,303 个 URL；原始数据与复现方法在报告内。

### v0.3.0 最新实测（2026-12-17，正式版 `b5e8464`；v0.4.0 沿用为性能锚点，未重跑）

> **口径（必读）**：v0.3.0 = v0.2.0（tag `5685080`）+ 夜间 6 项（`7b10d57`）+ Rule 32B（`fc4e1e6`/`6d24403`）+ 发布文档（`b5e8464`）。**v0.4.0 = v0.3.0 + i18n 全 UI + selfupdate（检查/下载/SHA-256/暂存）+ m00900 HEAD-abort + 文档修复（未改规则引擎/判定；未重跑下列基准，性能数字仍为 v0.3.0 锚点）**。下表的官方数来自 2026-12-17 01:11 的**同窗 ABBA**（官方 vs T1；`final\official_compare_20261217\OFFICIAL_COMPARE_20261217.md`），**v0.3.0 与官方不在同一窗口**——凡 v0.3.0 对官方的比值均为**跨窗推算**，不是同窗直接对照（同窗 official-vs-v0.3.0 尚未补测）。夜间 6 项 ABBA 为**单 quad、n=2/臂、28/28 strict**，只是方向/量级证据；32B 延迟为**放宽窗 preliminary**（CPU 34–63%，n=4/臂）。绝对 µs 随窗口/负载漂移，不得把不同窗口/候选的绝对值相加、相减或外推。

| 维度 | 实测锚点 | 相对/判读 |
|---|---|---|
| 请求匹配均值（33k full_x） | 官方 **103.83 µs**（p50 62.95 / p95 315.9，01:11 同窗）；同窗 T1 **82.53 µs**；夜间 base `5685080` **82.60 µs** → **v0.3.0 70.19 µs**（−15.0%） | 同窗 T1/官方 = **0.795×**（−20.5%）、吞吐折算 1.26×；**v0.3.0/官方 ≈0.68× 为跨窗推算**；S4 独立复验：−12.01%（p50 −16.97%、p95 −8.32%；p99 未测） |
| 装载 + finalize（33k full_x，11 文件 / 52.4 MB） | 官方 **727.4 ms**（load 639.1 + finalize 88.3，01:11 同窗）；同窗 T1 **1,751.1 ms**（2.41× 官方）；夜间 base **1,747.6 ms** → **v0.3.0 1,280.1 ms**（−26.7%），其中 **finalize 832.2→391.1 ms（−53.0%）**；S4 独立：finalize −50.91%、total −25.44% | **跨窗推算** total 约为官方 **1.76×**（仍慢约 0.55 s；官方数为 01:11 同窗）；finalize 仍高于官方 88.3 ms（约 4.4×；阶段口径不同，仅量级参考）。此前 ≤1,800 ms 参考线：夜间组合 1,280.1 ms 已低于该线，但为单 quad、n=2/臂方向性证据，**是否据此正式关闭目标由对比报告/Lead 口径决定** |
| 规则数据 live heap / 每规则（33k） | v0.2.0/T1 210.49 MB / 243.41 B·条⁻¹ → **v0.3.0 203.84 MB / 235.72 B·条⁻¹**（−6.74 MB / −7.80 B，−3.20%）；S4 独立 ABBA 210,580,178→203,838,787 B（−6.74 MB，−3.20%） | **≤220 B/规则未达**（差约 15.7 B）；官方 `heap_alloc` 167.5 MiB ≈ 202.4 B/规则（口径不同；规则数据每规则 Rust 仍高约 16.5%，不能写“内存全面更省”）。33k 实测 max_raw_len=23,054 / max_pattern_end=5,424 → 零回退、零 spill；**11 形状 TSV 逐字节同、`393+121` 测试通过** |
| app 进程层（32B） | 稳态 private **−0.20 MiB**、idle WS **−0.76 MiB**（n=3/臂，进程间噪声 ±1.5 MiB 内）；PeakWS **−2.16 MiB**、PeakPaged −0.35 MiB | **app 层 OS 内存差在噪声内：不得宣称 app 进程省 2.7/6.4 MiB**；只能证 live heap 省 6.74 MB、OS 层不升高、峰值略低 |
| 夜间 6 项内存 | live heap 约 210.5 MB 持平（243.39→243.51 B/条）；private WS 266.3→264.1 MB（−0.8%） | 32B 的内存收益不来自夜间 6 项；夜间项收益在 finalize / 请求 / 响应 / 注入 |
| 判定一致性 | 夜间 7 形状 parity PASS（请求 3 形状 TSV/verdict/detail 同基线；响应 4 形状 APPLIED diff=0）；32B 11 形状 parity 逐字节同；规则数 864,775、parse_errors 2,389、dedup 101,198 不变；B05 未合入 | 无判定变化；详见报告 §0 与 CHANGELOG v0.3.0 |
| 32B 延迟影响 | full_x **+0.32%**、true_miss +1.47%、res_hit +2.02%（CI 均跨 0）；hit 首批 +2.27%，追加 hit-only −4.91%（CI 跨 0） | 四形状**无一致回退，不作“更快”宣称** |

**v0.3.0 的边界与未测**：夜间 6 项为单 quad/n=2、28/28 `compiler_seen=0`；未测 p99、峰值内存、长稳、真实 app/浏览器端到端、全 workspace 全量测试（`zen-rules`+`zen-filter` 64 target 为 615 passed/0 failed/17 ignored；S4 独立 PASS-WITH-RISK / 0 blocker，见 `final\night_integration_20261217\INTEGRATION_S4_VERDICT.md`）；5k load +5.6% 未定性。32B 的 2 GiB 规则上限、>125 来源 filter spill、1 MiB 级真实规则回退仅合成单测/静态审阅覆盖（33k 语料零回退零 spill）；延迟为放宽窗 preliminary（CPU 34–63%，n=4/臂），无严格安静窗。v0.3.0 未重跑真实浏览器整轮 / 八项验收 / soak / 87 万真实配置 24h；这些历史结论不因发布升级为已通过。**未合入/待裁决候选**（opt/load、E1 v2/v3、leaf_off、P1-a、B05、tree-alt/raw-alt 等；i18n/selfupdate/HEAD-abort 已随 v0.4.0 合入）逐项见 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)。

### 历史对照：T1/F 集成分支（2026-12-16 复验，非 v0.3.0 口径）

> 以下为 2026-12-16 **独立复验干净窗**（33k full_x 正向轮 R1，3 轮 99,909 样本，load 23–49；反向轮受编译风暴污染作废，bare 取 R2 clean 段正/反两轮）、**合并后短窗复测**（18:25–18:28，2 轮 ABBA）与 **F 合入后静默 ABBA**（20:09–20:11，2 轮/臂；F 只改装载/finalize，未重跑匹配 ABBA；9 档 TSV/判定仍与 base 逐字节相同，见对比报告 §3.3–§4.2）的**历史数据**，**不含夜间 6 项与 32B，不是 v0.3.0 口径**。绝对 µs 随窗口/负载漂移（官方 99.41→106.85 µs、base 331.9→347.59 µs），**结论看同窗相对 Δ**，不应当成稳定常数。**flat-first / `$cookie` 索引独立复验增补**：flat-first ABBA 与其它基准并发（非严格静默窗）；`$cookie` 独立 S4 ABBA rounds=1、load 14–63%（候选分支，非 T1 组合树）——装载/finalize、内存与 cookie 形状收益见下，绝对 µs 与 total 随窗口漂移；**不得与 v0.3.0 夜窗跨窗相加相减**。

### 历史引擎匹配速度（2026-12-16 T1/F 窗口；3 轮 / 99,909 样本）

| 指标 | 官方 v0.31.2 引擎 | ZEN-RS 旧基线 `e445f3e` | ZEN-RS 集成分支（优化后；flat-first / `$cookie` 索引独立收益见注） |
|---|---|---|---|
| 均值（干净窗 R1） | **106.85 µs**（99.4–107.5） | **347.59 µs**（331.9–354.4） | c4 101.50 µs；arch2 97.52 µs（**0.913×**）；合并后短窗 **90.35 µs**（**0.886×**） |
| p50 / p95 | 65.3 / 323.3 µs | 305.9 / 646.2 µs | c4 70.5 / 258.9；arch2 71.2 / 252.7；短窗 65.5 / 234.6 |
| 相对官方 | 1.00× | **3.25×**（3.25–3.30×） | c4 **0.950×**；arch2 **0.913×**；合并后短窗 **≈0.89×** |
| 裸 GET（bare，均值；p50 51.65） | 89.30 µs | 116.91 µs（1.31×） | c4 57.42；arch2 56.55；合并后短窗 **56.02 µs（0.629×）** |
| 装载 + finalize（11 文件 / 52.4 MB） | 684.9 ms（旧窗 607.2 + 77.8）；短窗 700–1,165 ms | **2,687 ms**（1,011.2 + 1,676.1；抖动 2,396–2,687） | **2,065 ms**（arch2；953.2 + 1,111.8）；**F 合入后 1,840.5 ms**（静默 ABBA 均值：load 919.5 + finalize 921；单跑 1,755–1,926；同窗 `766a3bd` 语义 base 2,116.5，finalize 1,153→921 / −20.1%）；合并后短窗 1,918–1,988 ms；**≤1,800 ms 未达**（均值 1,840.5、单跑 1,755–1,926，未稳健 ≤1,800）；**flat-first 独立复验**（F 基线→flat-first，非严格静默窗）：full finalize 933.28→826.38 ms（−106.90 ms，−11.45%；4/4 对为负）、total 1870.13→1749.40 ms（−6.46%）；独立基准复核（ABBA 终稿）usable finalize 956.86→853.33 ms（−10.82%）、total 1878.75→1830.18 ms（−2.59%，strict-alone −11.61% / −6.57%）；bare finalize 996.18→868.65 ms（−12.80%，3/4 对负、仅参考；基准复核 −10.80%）；同窗 base 非 1,840.5 窗，**不得跨窗相减**；**≤1,800 ms 仍未能稳健达到**；T1 组合树独立基准（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）：full_x n=2/2 finalize 950.40→854.30 ms（−96.10 ms，−10.11%）、total 1,894.16→1,796.31 ms（−5.17%）、load −0.19%、延迟均值 93.01→82.43 µs（−11.38%，p50 68.20→58.75）；33k cookie 四形状 finalize −9.49%～−16.36%、total −5.49%～−11.56%，延迟 −51%～−74%（res_miss −66.43%）；5k 四形状延迟 true_miss −66.00%、hit −60.47%、res_hit −79.40%、res_miss −72.45%，finalize −11.29%～−12.62%；bare_x finalize −11.56%、total −0.55%（base n=1、load +11.76% 噪声主导，仅参考）；不得与 F/FF/bench_next 跨窗相加相减；≤1,800 ms 仍未稳达 |

**条件**：同一 33,303 URL、各 3 轮 99,909 样本；两侧均为 `GET` + `Referer: https://example.com/` + `Sec-Fetch-Dest: script`
+ `Sec-Fetch-Site: cross-site` + 同 UA/Accept/Accept-Language（`$script` 与 `$third-party` 同时成立）、同语料同机、各自单进程；full_x 取 R1 正向轮（official→base→c1→…→arch2→cand），bare 取 R2 clean 段正/反两轮；双向 ABBA 见合并后短窗 2 轮。
**优化分解（同窗 R1）**：base 347.59 → c1 145.82（**−58.0%**，`$domain` 去分配 + 单遍早退）→ c2 144.17（mean −1.1%、p50 −5.4%，去重复 `matches_url`）→ c3 101.75（**−29.4%**，候选精确剔除）→ c4 101.50（p50 −6.0%，prefilter 优先）→ arch2 97.52（−71.9%，arena V2/零分配 domain 集/正则 intern/跨表暂存/A-fix）。
**口径**：单窗/单次测量，非稳定常数；绝对 µs 约 ±5–8% 窗口漂移；R1 正向顺序（base 先于优化臂）对后跑者不利；交叉核对（优化器独立窗）得 c4/官方 0.953×、base/官方 3.30×，与 R1 的 0.950×/3.25× 同向；**未做逐请求归因**（收益由 c1–c4/arch 提交逐级对照定位）。完整探针演进与源码指认见对比报告 §3.1–§3.2。**F 合入后（`opt/arch-f@880eb55`，merge `8f6e8c2`）**：独立复验与本机静默 ABBA（20:09–20:11，full/bare 各 2 轮/臂，`cargo_procs=0`）显示 F 只改装载/finalize——full load 963.0→919.5、finalize 1,153→921（−232，−20.1%）、total 2,116.5→1,840.5 ms（−13.0%，单跑 1,755–1,926）；bare load 942→893、finalize 1,076→856（−220，−20.4%）、total 2,018→1,749.5 ms（−13.3%）；延迟 p50 67.30→67.50 µs（+0.3% 噪声）/bare 39.95→39.95、mean 93.84→92.18（−1.8%）/60.76→59.70（−1.7%），无回退；8/8 verdict/TSV 哈希同基线。**F 合入后未重跑匹配 ABBA**；≤1,800 ms 未达（均值 1,840.5、单跑 1,755–1,926）。**flat-first / `$cookie` 精确名索引增补（2026-12-16，本地 T1 集成分支；独立复验）**：flat-first 独立复验（与其它基准并发、非严格静默窗）在 F 基线上测得 full finalize 933.28→826.38 ms（−106.90 ms，−11.45%；4/4 对为负）、full total 1870.13→1749.40 ms（−6.46%）、bare finalize 996.18→868.65 ms（−12.80%，3/4 对负、仅参考）、live heap 201.25→200.72 MiB（−0.53 MiB）、每规则 244.03→243.38 B；独立基准复核（ABBA 终稿）usable full finalize 956.86→853.33 ms（−10.82%）、total 1878.75→1830.18 ms（−2.59%；strict-alone −11.61% / −6.57%）、bare finalize 907.81→809.78 ms（−10.80% / total −6.22%）。`$cookie` 精确名反查索引独立 S4（候选分支，非 T1 组合树；ABBA rounds=1、load 14–63%）在 33k/5k：full_cookie_true_miss −61.5%/−68.8%、full_cookie_hit −53.1%/−61.6%、res_cookie_hit −63.0%/−78.8%、full_nosite −19.5%/−9.6%、bare −7.4%/−15.6%；12/12 决策一致、21/21 案 ON/OFF 对拍一致、74/74 探针通过；独立基准复核同向（33k 关键形状 −55.6%～−75.8%，5k −61.4%～−80.3%，每臂 n=1–2 仅作辅助）。**仍 ≤1,800 ms 未稳达、≤220 B/规则未达；T1 组合树对拍已通过（9/9 与 F 基线逐字节相同、21/21 ON/OFF 同）；T1 组合树独立基准（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）：full_x finalize 950.40→854.30 ms（−10.11%）、total 1,894.16→1,796.31 ms（−5.17%）、延迟均值 93.01→82.43 µs（−11.38%）、live_heap −0.25%～−0.26%（−0.51~−0.53 MiB）、每规则 244.03→243.41 B；33k res_hit −74.41%、res_miss −66.43%；5k true_miss −66.00%、hit −60.47%、res_hit −79.40%、res_miss −72.45%；不将上述不同窗口/候选的绝对值相加、相减或外推为 T1 组合总时长。**

**判定一致性（同条件）**：blocked 5,559 vs 5,560（Rust 仅多 1 条 `translate.googleapis.com/element/log`）；改写/重定向 899 vs 901
（Rust 仅多 2 条 `ssl.p.jwpcdn.com/.../googima.js`）；官方项全部被 Rust 覆盖。合并后及 F 合入后 9 档 33k/5k TSV 与 base/arch2 **逐字节相同**（SHA-256 全同；full_x `2e488c49…`、bare_x `b5ef7319…` 等），规则数 864,775、parse_errors 2,389、dedup 101,198 不变；flat-first 独立复验 33k full/bare TSV 与 F 基线逐字节相同（full_x `2e488c49…`、bare_x `b5ef7319…`，8/8 次同；blocked 5,560/redirected 901/applied 7,430；5,548/319/6,484），决策/计数不变；$cookie 精确名索引独立 S4 21/21 案 ON/OFF 逐字节一致、12/12 新增 cookie 形状决策/applied 一致；T1（flat-first + $cookie 精确名索引；不含 $cookie 目标域联动）组合树 9 档/21 案独立对拍已通过（9/9 与 F 基线逐字节相同、21/21 ON/OFF 逐字节一致），独立 delta 复验 PASS-WITH-RISK；组合计时/内存独立基准已实测（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1：full_x finalize −10.11%/total −5.17%、live_heap −0.25%～−0.26%；≤1,800 ms/≤220 B 仍未达）。

### 历史引擎内存（2026-12-16 T1/F 口径；独立复验 + F 合入后）

| 指标 | 旧基线 `e445f3e` | 集成分支（arch2 + F 合入后） | 目标与判读 |
|---|---|---|---|
| live heap（33k full_x） | 232.56 MB（221.8 MiB） | **211.0 MB（201.3 MiB）**（arch2 210.50 MB；F +0.5 MB） | **−9.27%**（arch2 −9.48%） |
| 每规则活堆 | 268.93 B/规则 | **244.02 B/规则**（arch2 243.42 B；F +0.6 B） | **≤220 B 未达**（差 24.0 B）；eager 回放 265.8 B/规则 |
| 整进程 WS | 287.3–289.5 MB | 256.5–257.9 MB（arch2；短窗 256.7–261.9 MB；F 独立窗相对同窗 base −10.3%，本机 F 单轮 battery 256.9–258.4 MB） | **−10.1%～−10.7%** |
| flat-first（独立复验，F 基线→flat-first） | — | live 201.25→200.72 MiB（−0.53 MiB，−0.26%）；每规则 244.03→243.38 B（−0.65 B）；WS 256.52→255.14 MiB（−0.54%，噪声级）；峰值 WS/私有 −1.2%/−0.94%（噪声） | ≤220 B 仍未达（差约 23.4 B）；T1 组合树独立基准（10 形状、37 strict 行；35 槽位两臂 n=2、3 形状 base n=1）：live_heap −0.25%～−0.26%（−0.51~−0.53 MiB）、bytes/rule 244.03→243.41（−0.62 B，各形状 243.39–243.42）、peak_wset −0.19%～−1.28%、peak_pagefile −0.37%～−1.32%（无增长）；private_ws 混合（−6.49%～+3.11%，噪声） |
| F 内存代价（vs arch2） | — | **+0.50 MB（+521,572 B）＝死结构 427,721 B（82.0%）＋叶池 slack 98,264 B（18.8%）− 残差 4,413 B；+0.6 B/规则** | lazy freeze 剪枝的设计代价；`shrink_to_fit` 未做 |
| 官方对照 | 官方 v0.31.2（867,567 条）：3 轮后 WS 408.3–410.1 MiB / 私有 441.6–443.5 MiB（独立复验 R1 窗；合并后短窗 clean_ab 实测 WS 404.9–407.1 / 私有 441.9–444.7 MiB）；`heap_alloc` 稳定 167.5 MiB（增长是 Go GC 堆目标扩张） | 同左 | 两侧口径/进程模型不同，不能简单说谁更省，不能据此判泄漏 |

内存目标 ≤220 B/规则 **未达**：**flat-first 已并入 T1**（独立复验：live 201.25→200.72 MiB、每规则 244.03→243.38 B，仍差 ~23.4 B；WS 变化为噪声级）；**F 已合入**（arch2→F 基线 live +0.5 MB、每规则 +0.6 B，来自冻结保留的死结构/叶 slack，无规则对象保留）；`$cookie` 精确名索引内存影响仅实施方自测（索引约 25–35 KB 估算，RSS/私有提交 +0.0–0.5 MB 在噪声内；**未独立测量**）；**E1 未合、1b-B 待评估**；L/D1/E 未落地；eager 回放 265.8 B 为探针参考值、未独立重跑；T1 组合树独立基准（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）实测：live_heap −0.25%～−0.26%（−0.51~−0.53 MiB）、每规则 244.03→243.41 B（−0.62 B，各形状 243.39–243.42；≤220 B 未达、差约 23.4 B）、peak_wset/peak_pagefile 无增长（−0.19%～−1.28% / −0.37%～−1.32%）、private_ws 混合（−6.49%～+3.11%，噪声）；`$cookie` 索引增量低于分辨率未单独分离。

### 历史结论摘要（T1/F 口径；v0.3.0 以本节上方为准）

- **速度（主结论）**：旧基线对齐真实 Script + 第三方条件后匹配均值约为官方 **3.25×**（347.59 vs 106.85 µs）；并入 c1–c4 引擎优化与架构 A/C1/C2/B/A-fix 后，集成分支落到官方同档并略优：**c4 0.950×、arch2 0.913×、合并后短窗 ≈0.886×**（bare ≈ **0.63×**）。原 P0 匹配差距已关闭；绝对数随窗口漂移，结论用同窗相对 Δ。
- **装载/finalize**：base 2,687 ms → arch2 **2,065 ms**（−23%，base 抖动 2,396–2,687；合并后短窗 1,918–1,988 ms）→ **F 合入后 1,840.5 ms**（静默 ABBA 均值；load 919.5 + finalize 921；单跑 1,755–1,926；同窗 `766a3bd` 语义 base 2,116.5，finalize −20.1%、total −13.0%）；官方 684.9 ms（旧窗）/ 700–1,165 ms（短窗）；**目标 ≤1,800 ms 未达**；**flat-first 独立复验**（F 基线→flat-first，非严格静默窗）：full finalize 933.28→826.38 ms（−11.45%）、total 同窗 1,870.13→1,749.40 ms（−6.46%；独立基准复核 usable −10.82% / −2.59%）、bare finalize −12.80%（仅参考）；**≤1,800 ms 仍未稳达**；**flat-first 已并入 T1；E1 未合；1b-B 待评估**；T1 组合树独立基准（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）：full_x finalize 950.40→854.30 ms（−10.11%）、total 1,894.16→1,796.31 ms（−5.17%）、load −0.19%、延迟均值 93.01→82.43 µs（−11.38%）；33k cookie 四形状 finalize −9.49%～−16.36%、total −5.49%～−11.56%，res_hit −74.41%、res_miss −66.43%；5k 四形状 true_miss −66.00%、hit −60.47%、res_hit −79.40%、res_miss −72.45%，finalize −11.29%～−12.62%；bare_x finalize −11.56%、total −0.55%（base n=1、load +11.76% 噪声主导，仅参考）；**≤1,800 ms 仍未稳达**；3 形状 base n=1（33k_res_cookie_hit、5k_full_cookie_hit、33k_bare_x）。
- **内存**：live heap 232.56→**211.0 MB（−9.27%）**（arch2 210.50 MB；F +0.5 MB）、每规则 268.93→**244.02 B**（arch2 243.42 B；F +0.6 B；≤220 B **未达**）、WS **−10.1%～−10.7%**；eager 回放 265.8 B；**flat-first 独立复验**：live 201.25→200.72 MiB（−0.53 MiB）、每规则 244.03→243.38 B（≤220 B 未达，差 ~23.4 B）、WS 变化噪声级；F 已合入（死结构 + 叶 slack 保留，无规则对象保留）；`$cookie` 精确名索引内存仅实施方自测（约 25–35 KB 估算/噪声内，**未独立测量**）；E1 未合、1b-B 待评估、L/D1/E 未落地。
- **稳定性**：引擎 99,909 次匹配两侧 0 错误。90s 代理 soak（8 并发、全阻断 HTTP 热路径）：官方 219,440 请求全 403（拦截页）、Rust 307,216 请求全 204（空响应），均 0 errors、无崩溃、自行退出、端口释放，首批流量后工作集进入平台（官方 399.2–399.5 MiB、Rust 312.6–312.7 MiB）。两侧拦截响应形态不同，**不是同条件吞吐对照；90s 也不能判泄漏**；soak 为 12-16 旧基线轮，集成分支未重跑。官方完整 GUI 未运行（`-start` 会装 CA、写系统代理），应用级长稳无同条件对照。Rust 历史：3,144 条沙箱 2h 净 +0.078 MB/h（平台），但 872,968 条 2h +6.21 MB/h 未达判据、根因未定位；真实浏览器 12-13 轮 `PASS-WITH-RISK`（对象为冻结 exe），当前树未复跑；T1 组合树未重跑 soak/真实浏览器/八项验收。
- **判定一致性**：同条件下 blocked 差 **1** 条（5,559 vs 5,560）、改写差 **2** 条（899 vs 901），均 Rust 更严；官方项全部覆盖。`parse_errors=2,389` 与这 3 条残留的因果未做规则级 trace（同形后决策基本一致，影响 ≤3 条或 0，但未证）。合并后及 F 合入后 9 档 TSV 逐字节相同（full_x verdict `dba1a8aa…`/detail `4f8fad0a…`、blocked 5,560、redirected 901、applied 7,430 不变）；flat-first 独立复验 33k full/bare TSV 与 F 基线逐字节相同；`$cookie` 精确名索引独立 S4 21/21 案 ON/OFF 逐字节一致（12/12 决策一致、74/74 探针）；T1 组合树 9 档/21 案独立对拍已通过（9/9 与 F 基线逐字节相同、21/21 ON/OFF 逐字节一致）。
- **对齐与剩余差距**：已并入字符集改写、`$~all` 拒绝、重启 `--start`、extendedcss/IIFE、迁移与默认 URL、更新常量、dup H1/H2/L1b/L1c/L2a/L3 与引擎/架构线（含 F `opt/arch-f@880eb55`、flat-first 扁平装载/树延迟建、`$cookie` 精确名反查索引 ZEN_COOKIE_INDEX）；**flat-first 已并入 T1（组合树独立 delta 复验 PASS-WITH-RISK；组合计时/内存独立基准已实测，10 形状、37 strict 行、1 quad；35 槽位两臂 n=2、3 形状 base n=1；≤1,800 ms/≤220 B 仍未达）；E1 未合、1b-B 待评估**；**未并入** trusted 脚本并集（保持拒绝，待用户裁决）、链式空闲 180s（保持 30s）、G6 列表下载走上游、G8 PAC `?v=`（部分）、PO-3 iframe/PO-4 SW（暂缓）、H4–H8/L1a 等。源码级剩余：zstd 8 MiB 窗口上限、zstd/brotli 解码器复用；`$jsonprune`、`$cookie` 目标域联动、DoH/CNAME、按应用路由、脚本库、自更新、hwkey 等缺口仍在。Rust 领先项：TLS + HTTP/2 双层指纹镜像、单跳上游代理、冻结无锁 arena 规则树、generic 分桶与 removeparam 反查、并行装载、单进程无 WebView2、不静默装 CA。逐条证据与优先级见对比报告。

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
