# status=active | date=2026-12-17 | verified_at=2026-12-17 15:12 | depends=Cargo.toml#sha256:817f6721b598b026 | supersedes= | scope=ZEN-RS 版本更新日志（v0.2.0 起；发布流程见 docs/RELEASE_PROCESS.md）

# 更新日志（CHANGELOG）

本文件记录 ZEN-RS 的版本更新。版本号三处一致：`Cargo.toml`（`[workspace.package] version`）↔ git tag `vX.Y.Z` ↔ GitHub Release tag；**每次发布 GitHub 必须同时上传该版本最新成品 exe 与 `SHA256SUMS.txt`**，具体步骤见 [`docs/RELEASE_PROCESS.md`](docs/RELEASE_PROCESS.md)。实测数字与口径详见 [`README.md`](README.md) 与 [`docs/COMPARISON_OFFICIAL.md`](docs/COMPARISON_OFFICIAL.md)。

## v0.4.0 — 未发布（预留，2026-12-17）

- 本分支 `docs/v0.4.0-fixes` **仅做文档修正，不含功能变更、未 bump 版本号**（`Cargo.toml` 仍 0.3.0）；v0.4.0 的最终合并项、版本号与发布说明待 Lead/发布 owner 定稿后填写，**本节内容未定，不构成发布承诺**。
- 候选 / 待用户裁决项（i18n、selfupdate、`opt/load-20261217`、E1 raw v2/v3、leaf_off、B05、tree-alt/raw-alt、m00900 HEAD-abort 等）逐项见 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)；是否合入及默认行为由用户/Lead 裁决，本文不预先宣称已支持。

## v0.3.0 — 2026-12-17

相对 **v0.2.0**（tag `v0.2.0` → `5685080`；其父 `333b6e5` 为 `release: v0.2.0`；master 基线即 `5685080`）的累计更新。本轮只合入各候选独立复验 PASS-WITH-RISK / 0 blocker 的新提交：夜间 6 项（集成分支 `integration/night-20261217` @ `7b10d57`）＋ 32B Rule 布局压缩（`fc4e1e6` + R1 修复 `6d24403`，只改 `crates/zen-rules/src/{rule.rs,exception.rs}`）；**发布提交 = `b5e8464`**（tag `v0.3.0` / master / Release 均指向它；`b5e8464` 相对 `6d24403` 仅改 README/CHANGELOG 文档）；`b937747`（`release: v0.3.0`，05:20）早于 `fc4e1e6`/`6d24403`，**不是发布提交**；不含改变过滤判定结果的功能变化（B05 未合入）。

### 性能与资源

- **规则构建 / 冻结池化 + 并行**（buildfreeze-clean `d2993c4`）：装载期扁平收集，`ensure_tree` / `freeze` 一次物化；新增池化构建器（`zen-core/src/ruletree/poolbuild.rs`）直写冻结 arena（省去盒装节点中间态），按前缀分桶后多线程构建再按序归并；单规则语义/结果不变。
- **请求期正则预筛**（request-path `4cc4324`）：编译成功后提取必要条件（字面量/长度/后缀，`regex_hints.rs`），只有必然不匹配时短路，其余仍走原引擎。
- **响应 Cookie 批量改写与候选剪枝**（response-path `002171c`）：纯 `$cookie` 规则走 `CookieBatch` 批量改写；无 `Set-Cookie` 时跳过恒不生效的纯 cookie 响应候选。
- **域名后缀哈希索引 + 零克隆 + CSS 缓存**（domain-index-clean `d5726fe`）与**回退精确切片**（fallback `78e4cd3`）：主机名匹配改后缀哈希索引（9,249 主机五列 0 不一致；8 组加速 18.4×–3,674×）；注入 ASSETS 回退改精确切片拼接，不再全量解码。
- **TLS / 连接池保真修正**（fidelity `bd53f8a8`）：ALPN 结论缓存按 offered 画像隔离；池复用保留 `Connection` 头大小写（响应字节/判定不变）。
- **组合实测（6 项集成树）**：33k_full_x 最终化 832.2→391.1 ms（−53.0%）、总耗时 1,747.6→1,280.1 ms（−26.7%）、请求均值 82.60→70.19 µs（−15.0%）；33k_bare 最终化 −51.9% / 总耗时 −25.7% / 请求均值 −13.5%；5k_full_x 最终化 −48.7% / 总耗时 −20.0% / 请求均值 −18.3%；响应四形状均值 none 44.81→22.27 µs（−50.3%）、true_miss −20.0%、miss −18.1%、hit 70.53→49.15 µs（−30.3%）；注入 ASSETS real 104.4→19.8 µs（5.26×）、回退组 863.9→52.3 µs（16.5×，−93.9%）、非回退组不动；live heap 持平（≈210.5 MB、243.4→243.5 B/规则），private WS −0.8%~−4.1%。
- **口径与限制**：整机 ABBA 为单 quad、n=2/臂（28/28 编译零干扰），单机单窗、绝对值随窗口漂移；ASSETS 为同窗单轮三探针（±10–15%）；未做多轮/长稳/峰值/真实 app 端到端。≤220 B/规则目标仍未达。数据来自 `final\night_integration_20261217\INTEGRATION_REPORT.md`（§4.1/§4.2）。
- **内存：Rule 40B→32B**（32B Rule，`fc4e1e6` + R1 修复 `6d24403`）：`Rule` 40B→32B（`RawText` 16B + `Option<Box<RuleTail>>` 8B（内联 tail 指针）+ `disable_key` 4B + `meta` 4B；`RuleTail` 本体 24B→32B），`ExceptionRule` 同步缩到 32B；`pattern_end` 并入 `RawText.second` 位域，filter 来源 id 进 `meta` 位域（126=无来源、127=溢出到 `RuleTail::spill_filter`）；`len>65535` 或 `pattern_end>32767` 的规则回退 `Owned`（不丢语义），`Owned` 长度上限 2^31−1 超限显式报错不截断；`RuleTail` 因溢出槽 24B→32B（22,700 条有 tail 的规则各 +8B）。33k 实测：live heap **210.58 → 203.84 MB（−6.74 MB，−3.20%）**、**243.509 → 235.716 B/条（−7.80 B/条）**；与结构预期 −6,736,600 B 差约 0.55–3.3 KB（分配器/统计噪声）；33k 语料 max_raw_len=23,054、max_pattern_end=5,424、来源 id 最大 28/20 → 零回退、零 spill。OS 进程层：稳态 private 均值 −0.20 MiB、idle WS −0.76 MiB（n=3/臂，落在进程间噪声 ±1.5 MiB 内），PeakWS −2.16 MiB、PeakPaged −0.35 MiB（不升高、峰值略低）；**不宣称 app 进程省 2.7/6.4 MiB**。延迟（放宽窗 ABBA，n=4/臂，CPU 34–63%，preliminary）：full_x **+0.32%**（CI 跨 0）、true_miss +1.47%（CI 跨 0）、res_hit +2.02%（CI 跨 0）；hit 首批 +2.27% 但追加 hit-only（n=4/臂、comp=0）**−4.91%**（CI 跨 0，p95 −1.34%、p99 −1.97%，watch 解除）→ 四形状**无一致回退**，不作「更快」宣称。限制：2GiB 规则上限、>125 来源 spill、1MiB 级真实规则回退仅合成单测/静态审阅覆盖，真实大语料频率未评估。

### 修复

- **B0 尖括号转义假阴性**：`regex_hints` 对 `\<` / `\>` 等转义/断言的处理修正（旧 `6ae0a2b` 会误跳过应命中规则，`4cc4324` 修复并由回归用例覆盖）。
- **B1 深嵌套正则栈溢出**：`RegexHints::analyze` 增加深度上限（≤250，超限返回 None 回退全量求值）；只在正则引擎编译成功后提取，失败路径不再触发分析。
- **B1 CookieBatch 非法 Set-Cookie 延迟校验**：`CookieBatch::apply` 每条规则改写后立即 `HeaderValue::from_str` 校验，非法行即 `remove` 且不前进索引，恢复旧逐条路径的可见性与计数时序。
- **update_check_config 测试**：不再写死“清单 0.2.0 应判定有更新”（版本 bump 后必然失效），改为大于当前 `VERSION` 的 99.0.0。

### 验证摘要

- 6 项组合（`7b10d57`）：7 形状 parity 全 PASS（请求 3 形状 TSV/verdict/detail 与 base 相同；请求级 APPLIED 行清单 diff=0：33k_full_x 33,303 行/有值 6,459、33k_bare 33,303/5,809、5k 5,000/119；响应 4 形状 8,000/8,000 行 APPLIED diff=0）；注入 ASSETS 6 集 47,418 行五列 diff=0。
- 测试：`zen-rules` + `zen-filter`（`--features zen-filter/real-rules`）64 个 target 合计 **615 passed / 0 failed / 17 ignored**（EXIT 0）；含 B0/B1 回归（`regex_hints` 14 用例 ok、两项 cookie batch 用例 ok）。6 项 HEAD 重建 3 个对拍探针、注入探针与 64 个测试 target 均 rc=0。
- 独立审阅：6 项候选各自 PASS-WITH-RISK（0 blocker）——buildfreeze、fidelity、domain-index、fallback、request、response；6 项组合整体独立复验与各候选残余见 `final\night_integration_20261217\INTEGRATION_REPORT.md` §2/§7。
- **32B Rule（`6d24403`）独立复验（`final\mem_round3_20261217\32B_FINAL_VERIFY.md`）**：内存收益成立；四形状无一致回退（放宽窗 preliminary，见上）；11 形状 parity 逐字节同（full_x TSV sha16 `2e488c4923e5f04b`、bare_x `b5ef7319…`、5k_full_x `a59fa059…`；verdict/detail/计数全同）；`393+121` 测试通过（0 failed）；app 进程层稳态/峰值不升高（n=3/臂，差异在噪声内）。
- 冒烟：`--version` → `zen-plus-rs 0.3.0`（EXIT 0）；`--help` EXIT 0；未知参数 EXIT 2（记录于 `final\release_v0.3.0\RELEASE_v0.3.0_CANDIDATE.md`）。

### 未合入 / 未做（如实）

- B05（`$cookie` 目标域联动等，会改变改写结果，需用户明确授权）未合入；E1 并行预取（无收益）、regexp tokenindex（更慢）、P1a 列表并发预加载（收益上限低、峰值高）未合；L 懒编译正则、D1 等未做。
- **P1-a 树列压缩（step16，`678022e`）未合入**：独立实测内存 −10.32 MB（210.57→200.25 MB），但请求 mean/p50/p95/p99 约 **+11–14%**（可解释为约 11.6k 步/请求的列访问代价）；32B＋P1-a 组合实测 live −17.06 MB / 223.77 B/条（可加性成立）仅作数据点，因继承 P1-a 延迟回退**不推荐默认合入**；32B 单用为首选。
- 6 项组合的整机多轮 ABBA、峰值/长稳、真实 app/浏览器端到端、33k 全量响应、`ZEN_COOKIE_INDEX=0` clean、全 workspace 全量测试未测；各候选 S4 未覆盖项继承（详见 `INTEGRATION_REPORT.md` §7 与各候选报告）。
- **未合入候选/待裁决项统一台账**（i18n、selfupdate、`opt/load-20261217`、E1 raw v2/v3、leaf_off、B05、tree-alt/raw-alt、m00900 HEAD-abort 等；含状态/收益/代价/证据路径/建议）见 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)。

### 已知限制

- 本版本为单台 Windows x64 构建，未做其它平台构建；**自更新未接入**：master 仅有只读检查更新代码（`zen-core/src/update.rs`；需手动配置 `update.manifestUrl`，默认空、无 UI 配置入口、无可触发的手动检查按钮），**自动下载 / SHA-256 校验 / 替换 exe 未实现**；升级请手动下载 Releases 资产替换 exe。已完成未合入的候选见 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)。
- v0.2.0 已列限制继续有效：87 万规则量级 + 24h 稳态内存/长稳未测；HTTPS 解密热态内存/延迟未测；真实浏览器整轮长测当前树未复跑；2 小时双臂内存长稳仅 3,144 条规则沙箱为平台；八项验收对象为 12-13 冻结 exe。
- 组合数字为单 quad / 单轮方向性证据；6 项组合整体独立复验见集成报告/verdict 文件，32B 见 `32B_FINAL_VERIFY.md`，均已取得 PASS-WITH-RISK / 0 blocker 结论。
- 32B 延迟证据为放宽窗 preliminary（CPU 34–63%，非 strict<30，n=4/臂方向级）；2GiB 规则上限、>125 来源 spill、1MiB 级真实规则回退仅单测/静态审阅覆盖（33k 语料零回退零 spill）；app 层内存差在噪声内（不得宣称省 2.7/6.4 MiB）。

### 升级与回退

- 升级：在 [Releases](https://github.com/wlfzsd/ZEN-RS/releases) 下载 `zen-plus-rs-v0.3.0-windows-x64.exe`（用 `SHA256SUMS.txt` 校验）→ 退出正在运行的 ZEN-RS → 用新 exe 替换旧文件（保留旧 exe 备份）→ 启动。
- 回退：退出新实例，重新打开旧 exe（旧 exe 保留即可）；配置 / 数据目录 `%AppData%\Zen`、`%LocalAppData%\Zen` 与 Go 版 / 旧版兼容。

### 勘误（v0.3.0 发布后补记，2026-12-17）

以下为 v0.3.0 发布（13:44）后核实并补记的更正。**已发布的 GitHub Release 正文是不可变历史记录**；与正文冲突处，以本 CHANGELOG / README / [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md) 为准。

- **发布提交/基线**：v0.2.0 tag 指向 `5685080`（父 `333b6e5` = `release: v0.2.0`）；v0.3.0 发布提交/tag/master = `b5e8464`；`b937747` 不是发布提交（见 v0.3.0 首段）。
- **E1 表述**：Release notes 的"E1 仅原型"在发布时已过时——E1 raw v2（`8ed68ce`：live −33.64 MB、204.60 B/条；S4 PASS-WITH-RISK **仅默认 off**；full_x 均值 +1.73%/p99 +2.25%，warm +5.44%）与 v3（`3fb6324`：post-warm −30.50 MB；G2 FAIL：full 均值 +1.20%/p99 +3.92%、bare +1.84%/p99 +6.61%、warm +6.37%；G4 R1 未修）**均未合入**（v3 14:06 定稿晚于 13:44 发布、14:27 终审不合入；详见 `final\e1v2_opt_20261217\E1_V2_V3_AUDIT.md` v1.2 与 `docs/PENDING_DECISIONS.md`）。
- **load-opt 提交号**：Release notes 写的 `8786428` 不存在；load-opt 实为 `opt/load-20261217@fbe7a65`（独立 ABBA：load −94.36 ms/−10.26%、total −114 ms/−8.63%；但 33k full_x 均值 +2.77%/p99 +6.39%、hit p99 +5.65% 未过"匹配速度不变或更快"，**未合入、待用户裁决**；报告 `final\mem_round3_20261217\LOAD_SPEED_OPT_20261217.md`、`LOADOPT_INDEPENDENT_CHECK.md`）。
- **未列出的未合入候选**：i18n（`feat/i18n-20261217@16b00dd` / `feat/i18n-full-20261217@27eede5`，审计时仍在补完/测试）、selfupdate（`feat/github-selfupdate@a5940f5` / `cand/selfupdate-v0.4.0-20261217@7b5ae26`，只做只读检查+自动下载+SHA-256 校验+暂存，**不替换/不重启**）、leaf_off（`cand/p1a-leafoff-20261217@f72c479`，否决）、tree-alt/raw-alt（仅模型研究，未原型）、m00900 HEAD-abort（主 checkout 未提交补丁已由 owner 移植到 `cand/head-abort-20261217@7645bb9`，待验证）等；统一台账见 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)。
- **README v0.3.0 发布行**：曾残留 `--version → 0.2.0`、旧 exe 文件名与"新 exe 未启动"旧文案（实际 `--version` 0.3.0、构建/冒烟产物为 v0.3.0、发布时点未启动）；已在 `docs/v0.4.0-fixes` 更正。同时修正本文件 `Rule` 布局表述：`Rule` 内联的是 `Option<Box<RuleTail>>` 8B（tail 指针），`RuleTail` 本体 24B→32B。

## v0.2.0 — 2026-12-17

首个带 GitHub Release 与成品 exe 的公开版本（`v0.1.0` 只是初始公开 master 基线，未打 tag、未发 Release）。相对初始公开版（`e445f3e`，2026-12-16）的累计更新如下；不含改变过滤判定结果的功能变化（B05 未合入，见"未合入 / 未做"）。

### 性能与资源

- **匹配时延（c1–c4 + 架构 A/C1/C2/B/A-fix）**：`$domain` 去分配与单遍早退、去掉重复 `matches_url`、候选精确剔除、prefilter 优先；arena V2、零分配域名集、正则 intern、跨表暂存。同 33,303 URL 语料（3 轮 × 99,909 样本）请求匹配均值 347.59 → 82.43 µs（−76.3%）、p50 305.9 → 58.75 µs；同窗官方 v0.31.2 参考 106.85 µs（单机单窗、绝对值随窗口漂移，结论看同窗相对 Δ）。
- **装载 / 收尾（flat-first，T1）**：装载阶段扁平收集、规则树构建推迟到 `freeze/ensure_tree` 一次完成；`$badfilter` 与覆盖扫描改扁平单遍（FNV 表 + 借用全量 + 单遍 coverage）。33k full_x 独立基准：finalize 950.40 → 854.30 ms（−10.11%）、total 1,894.16 → 1,796.31 ms（−5.17%）、load −0.19%。
- **F 候选（已含）**：`retain_by_identity` 树剪枝延迟到 freeze（F 独立终审 finalize −20%）。
- **`$cookie` 精确名索引（T1）**：按 Cookie 名给精确匹配 `$cookie` 规则建索引（`ZEN_COOKIE_INDEX`，4096 条上限，超限回退），不涉及 Cookie 的请求不受影响。33k 语料 cookie 四形状时延降 51%～74%（`res_hit` −74.41%、`res_miss` −66.43%）；5k 四形状降 60%～79%。
- **内存**：live heap 232.56 → 211.0 MB（−9.27%）、每规则 268.93 → 244.02 B、整进程 WS −10.1%～−10.7%（旧基线 → F 基线）；flat-first 后 live ≈200.7 MiB、每规则 ≈243.4 B（变化 −0.25% 量级）；`$cookie` 索引约 25–35 KB（实施方估算，未独立分离）。
- **未达目标如实**：≤1,800 ms 未稳达（T1 独立基准 total 均值 1,796.31 ms；F 静默 ABBA 1,840.5 ms）；≤220 B/规则未达（约 243.4 B）。

### 安全上限

- **zstd 解码窗口默认上限 8 MiB**：超过声明的 zstd 响应不再解码改写，原样透传（不报错、不断连、不返回 5xx）；可用 `ZEN_ZSTD_WINDOW_LOG_MAX` 覆盖（`0` 恢复旧行为，10–27 按 2^N 字节，非法值回落默认并告警）。独立复验：默认配置 183 项通过 / 1 忽略、真实规则集 221 项通过 / 2 忽略；本次 release 构建重跑 zstd 4 组 8 项全过；"生效值自报"日志行未在真机独立抓到（如实标注，属未验证小边角）。

### 兼容与对齐修正

- 非 UTF-8 响应（GBK / Shift_JIS / UTF-16 等）识别、解码、回写对齐 Go 版；`$~all` 拒收；extendedcss 规则包同步官方最新（IIFE 包装）；配置迁移（v0.26.1 / v0.27.0）与 AdGuard 默认 Windows 地址；导入配置后重启仅代理在跑才带 `--start`；规则树节点计数尾哨兵修复（>65535 边界已加回归测试）；上游基准 / 更新日志地址改到 v0.31.2 / fork。
- 六处重复计算 / 多余拷贝清理（DUP 组）：复用已解析 URL 与脱敏结果、缩小首字节探测请求体、无 `#include` 时按字节跳过扫描、新缓存列表数据移动而非复制、GUI 日志按需加载、读配置单字段不再克隆整份配置。
- 文档 / 基准：`docs/COMPARISON_OFFICIAL.md` 更新 T1 口径与独立基准；README 同步。

### 未合入 / 未做（如实）

- **B05**（`$cookie` / CSP / 权限 / removeparam 的目标域联动）：会改变实际改写结果（约 76 行 applied/redirected 不同），需用户明确授权；仍在 `feat/parity-gaps`，未合入。
- E1 并行预取（实测无收益，未合）；tokenindex（更慢，已放弃）；P1a 列表并发预加载（探针上限仅省 80–95 ms、可能多占约 100 MB，未做）。
- `$jsonprune` AdGuard 方言、DoH / CNAME、按应用路由、**自更新**、hwkey、trusted 脚本并集、链式空闲 180s、G6、G8、PO-3 / PO-4、H4–H8 / L1a 等仍缺（详见 README"已知限制与未测"与对比报告）。

### 验证摘要

- T1 组合（flat-first + `$cookie` 精确名索引，不含 B05）独立复验 PASS-WITH-RISK：全量 1,315 passed / 0 failed / 21 ignored（106 次 test result / 104 个目标；zen-rules 368/0/15）；独立 `zen-filter` real-rules 209 passed / 0 failed / 2 ignored；9 档 TSV 与 F 基线逐字节相同、21/21 开关案 ON/OFF 一致。
- zstd 窗口上限独立复验 PASS-WITH-RISK（见上）；本次 release 构建 `--version` / `--help` 退出码 0、未知参数退出码 2。
- 独立基准：10 形状、37 strict 行、1 quad、单机（详见 `final\verify_opt\BENCH_T1_INDEPENDENT.md`）。

### 已知限制

- 87 万规则量级 + 24h 稳态内存 / 长稳未测；HTTPS 解密热态内存 / 延迟未测；真实浏览器整轮长测仅 12-13 一轮（当前树未复跑）；八项验收对象为 12-13 冻结 exe（本次 exe 未复跑）；2 小时双臂内存长稳仅 3,144 条规则沙箱为平台，872,968 条 2h 私有提交 +6.21 MB/h 未达判据、根因未定位。
- **自更新未接入**：应用内只读检查更新已存在但默认关闭、无 UI 配置入口（`update.manifestUrl`）；自动下载 / SHA-256 校验 / 替换 exe 未实现；升级请手动下载 Releases 资产替换 exe。候选见 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)。
- 构建机为单台 Windows x64；未做其它平台构建。

### 升级与回退

- 升级：在 [Releases](https://github.com/wlfzsd/ZEN-RS/releases) 下载 `zen-plus-rs-v0.2.0-windows-x64.exe`（用 `SHA256SUMS.txt` 校验）→ 退出正在运行的 ZEN-RS → 用新 exe 替换旧文件（保留旧 exe 备份）→ 启动。
- 回退：退出新实例，重新打开旧 exe（旧 exe 保留即可）；配置 / 数据目录 `%AppData%\Zen`、`%LocalAppData%\Zen` 与 Go 版 / 旧版兼容。
