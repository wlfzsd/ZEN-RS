# status=active | date=2026-12-18 | verified_at=2026-12-18 01:30 | depends=README.md#sha256:eff2038c4b3feb31,CHANGELOG.md#sha256:437e2ca7cd225dc6 | supersedes= | scope=未合入候选 / 待用户裁决项台账（2026-12-18 README/文档更新后快照，不升版本；i18n/selfupdate/head-abort 已合入 v0.4.0；托盘+--debug-instance+O2-only 已合入 v0.4.1；最新发布 v0.4.1；不构成“已支持/已发布”声明）

# 未合入候选与待裁决项（PENDING DECISIONS；含 v0.4.0 已合入记录）

> **快照时间**：2026-12-17 15:00–15:16（Asia/Shanghai）为原始未合入审计快照；**2026-12-17 15:40 更新（v0.4.0 发布）**：i18n（`5cd3cb3`）、selfupdate（`7b5ae26`）、m00900 HEAD-abort（`7645bb9`）三个候选已合入 **v0.4.0**（`release/v0.4.0` → `master`，tag `v0.4.0`；证据见 `CHANGELOG.md` 的 v0.4.0 节与 GitHub Release）。基线：`master` = v0.4.0 发布提交（tag `v0.4.0`）。**2026-12-17 17:05 更新（v0.4.1 发布）**：v0.4.1 为补丁发布，仅合入托盘显示修复 + `--debug-instance`（`cand/tray-debug-20261217@edb497f`，`release/v0.4.1` → `master`）。**2026-12-17 17:15 最终合并集更新**：v0.4.1 追加 **O2-only**（`4c04bac`，`apply_badfilters` 并行只读扫描，cherry-pick → `484341a`，default-on、`ZEN_BADFILTER_PARALLEL=0` 回退）；**O1a（`cb7ca87`）与 E1 raw v2/v3 本轮不合入**（E1 v2 的 default-on 需先修 R1+flip+重验）。**仍未合入/待裁决**：E1 raw v2/v3、O1a/其余 load-opt、leaf_off/P1-a、B05、tree-alt/raw-alt 等（见下表）。**2026-12-18 01:20 更新（文档修订，不升版本）**：README 按 round5 同口径重写、对比文档更名 `COMPARISON_ZENDESKTOP.md`（仅文档；无源码/功能改动，**不升版本、不发新 Release，最新发布仍 v0.4.1**；此前 2026-12-17 曾误将纯文档更新作为 v0.4.2 提交并发布，已撤回）；未合入/待裁决清单不变。**本文件其余项仍是“未合入 / 待用户裁决 / 已否决”**，不表示已支持、已发布或已获授权；§1/§2/§8 正文为合入前的 15:00–15:16 审计快照原文（保留作记录），状态以本总表与各节首行更新为准。
>
> 分支 tip 在审计后仍可能移动；各条目状态以本文件总表与各节首行更新为准（所有原“待补”项已结项，见 §10）。证据路径位于交付包 `测试临时\zen-rs-release-20261216\final\`（不随公开仓库发布）；分支/commit 可用 `git show <commit>` 核对。

## 0. 一页总表

| 项 | 状态 | 分支 / commit（快照） | 一句话（收益 vs 代价） | 建议动作 |
|---|---|---|---|---|
| i18n 多语言 | **已合入 v0.4.0** | `feat/i18n-full-20261217`：`27eede5` + `5cd3cb3`（合入 `release/v0.4.0`） | 12 语种官方词表 + 全 UI 接线（UI 生产段裸中文 191→0；官方 162 key 之外 10 语种回退英文、zh-TW 回退简体）；残余见 `docs/I18N.md` | 已随 v0.4.0 发布；残余（外围非界面中文 159 条/69 未接线、无真实 GUI 截图复验）为已知限制 |
| 自更新 selfupdate | **已合入 v0.4.0**（独立 S4 PASS-WITH-RISK / 0 blocker） | `cand/selfupdate-v0.4.0-20261217`：`86ef7d6` + `7b5ae26`（合入 `release/v0.4.0`） | 检查 + 自动下载 + SHA-256 校验 + 暂存；**不自动替换/重启**；默认 `Prompt` 启动约 10s 后 GET GitHub（旧版不联网）；不走系统代理 | 已随 v0.4.0 发布；默认 Prompt 联网、代理/重定向等风险见 CHANGELOG v0.4.0 与 `docs/SELFUPDATE.md` |
| **O2-only**（`apply_badfilters` 并行只读扫描） | **已合入 v0.4.1**（独立 S4 PASS-WITH-RISK / 0 blocker） | `cand/loadopt-safe-20261217` 父提交 `4c04bac`（cherry-pick → `484341a`；仅 `crates/zen-rules/src/networkrules.rs` +130/−13） | 只读扫描按 chunk 并行、按原索引顺序收集提交；finalize −3.9%～−8.9%（实现方口径；bench r4_o2 初步 −9%～−11%）；热路径无稳定回退（`r4_o2b` bare_x mean +1.3%、p99 略高，Lead 判“负面不大”）；33k 语义全等、内存零变化（噪声内） | 已随 v0.4.1 发布（default-on；`ZEN_BADFILTER_PARALLEL=0` 回退串行、`ZEN_BADFILTER_THREADS=1..64`）；未测 87 万规则/长稳/33k 以外规模 |
| `opt/load-20261217` | 部分合入 v0.4.1（**仅 O2-only `4c04bac`**）；**O1a `cb7ca87` 未合入·待证**；旧 `fbe7a65` 其余未合入 | `fbe7a65`（旧）；`cand/loadopt-safe-20261217`：`4c04bac`（已合入）→ `cb7ca87`（O1a，未合） | 旧候选 load −94.36 ms（−10.26%）但 full_x +2.77%/p99 +6.39% 未过门；O2-only 已取（finalize 收益、热路径无稳定回退）；O1a soak load −10.5% 但热 ABBA 无干净证据 | O1a 待干净 ABBA 后再议；旧 `fbe7a65` 其余不再默认合入 |
| E1 raw v2 | 已实现·未合入·仅默认 off 可选 | `cand/e1-raw-v2-20261217@8ed68ce` | live **−33.64 MB**（−15.98%，204.60 B/条）；full_x +1.73%、warm +5.44%、finalize +50–108 ms；S4 PASS-WITH-RISK 仅 default-off | 若用户要 default-off 可选档需裁决；不作为默认 |
| E1 raw v3 | 实验分支·未合入 | `cand/e1-raw-v3-20261217@3fb6324` | post-warm **−30.50 MB**；G2 FAIL（full +1.20%/p99 +3.92%、bare +1.84%/p99 +6.61%、warm +6.37%）；G4 R1 未修 | **不默认合入**；留实验分支待 v3.1（先修 R1 + 重过 G2） |
| leaf_off（P1-a leaf_off-only） | 已否决 | `cand/p1a-leafoff-20261217@f72c479` | live −3.45 MB，但 full_x +7.59%/p99 +8.48% | 不合入、留档 |
| B05 目标域联动 | 已实现·**用户未授权** | `feat/parity-gaps@20cab6c` | `$cookie`/CSP/权限/removeparam 目标域联动；约 76 行 applied/redirected 不同 | 等用户明确授权；未授权不合入 |
| tree-alt | 仅模型/集合探针·研究级 | 无产品分支 | H1 理想 22.63 MB / 现实 u32 18.85–20.95 MB；DAWG 11.59/9.98/8.37 MB；无 Rust 原型 | 用户若批准，先做 P0/H1 probe；不承诺上线 |
| raw-alt | 仅算术/小探针·研究级 | 无产品分支 | A1 mmap 模型 live/private −40.64~−40.89 MB 但 WS 不降（+52.47 MB）；无 Rust 原型/延迟未测；与 E1 互斥 | 用户若批准，先做 A1 原型 + 延迟测量 |
| m00900 HEAD-abort | **已合入 v0.4.0**（合入时 s4-reqp 独立 S4 在跑；结果以 Lead 通报为准） | `cand/head-abort-20261217@7645bb9`（合入 `release/v0.4.0`，3 文件 +345/−26） | 被拦不透明 `fetch(HEAD,no-cors)` 在传输层断开（h1 仅连接首请求；h2 reset 流）；GET/POST 仍 204；源站 204 不误伤 | 已随 v0.4.0 发布；已知取舍：h1 复用连接后续 HEAD 仍 204、MITM/h2 无运行时探针、真机 Chrome 未复测（见 CHANGELOG v0.4.0 已知限制） |
| 托盘显示修复 + `--debug-instance` | **已合入 v0.4.1**（独立 S4 PASS-WITH-RISK / 0 blocker） | `cand/tray-debug-20261217@edb497f`（合入 `release/v0.4.1`，8 文件 +1107/−11） | 托盘左键/菜单「显示窗口」/唤醒恢复并尝试前置窗口（不永久置顶）；`--debug-instance` 跳过单实例互斥、不激活已有实例 | 已随 v0.4.1 发布；**真机点击后前台需用户实点确认**（S4 强前台锁环境未独立确认）；`--data-dir` 不隔离 config/CA（见 CHANGELOG v0.4.1 / README） |

> 已合入 v0.3.0（不属待决）：夜间 6 项（`integration/night-20261217@7b10d57`）、Rule 32B（`fc4e1e6` + R1 `6d24403`）、发布提交/文档 `b5e8464`。**已合入 v0.4.0**：i18n（`5cd3cb3`）、selfupdate（`7b5ae26`）、HEAD-abort（`7645bb9`）、文档修复（`3455b7f`）+ 版本 bump/发布文档。**已合入 v0.4.1（补丁）**：托盘显示修复 + `--debug-instance`（`cand/tray-debug-20261217@edb497f`）+ **O2-only**（`4c04bac` → `484341a`，`apply_badfilters` 并行只读扫描）；**O1a（`cb7ca87`）/其余 load-opt 与 E1 raw v2/v3 本轮不合入**。**仍未合入/待裁决**：E1 raw v2/v3、O1a/其余 load-opt、leaf_off/P1-a、B05、tree-alt/raw-alt 等（见 §3–§7、§9）。

---

## 1. i18n 多语言

- **状态（15:40 更新）**：**已以 `feat/i18n-full-20261217@5cd3cb3` 合入 v0.4.0**（`release/v0.4.0` → `master`），12 语种全 UI 生效；以下为合入前 15:08 审计快照原文。
- **分支/commit（15:08 快照）**：
  - `feat/i18n-20261217@16b00dd`（`genesis base 437cd8b`，ahead 1；`21 files +3760/−78`）：接入官方 v0.31.2 的 12 语种词表 + 部分界面接线；报告 `final\i18n_20261217\I18N_REPORT.md`（01:19），另有 12 语种 JSON、`docs/I18N.md`（仅分支）。旧分支留档，以 `feat/i18n-full-20261217` 为准。
  - `feat/i18n-full-20261217@27eede5`（基于 `b5e8464`，ahead 1；同 `21 files +3760/−78`）：12 语种扩展版；审计时 i18n 子代理仍在 `worktrees\zen-rs-i18n-full` 补完/测试（`final\i18n_20261217\test_full.log` 15:07 仍在更新）。**本审计未触碰该 worktree**。
- **master 真实状态**：`crates/zen-gui/src/i18n.rs` 仅 `Lang::ZhCn` / `Lang::EnUs`（`:12-16`），`Lang::all()` 返回 2 项（`:50-52`），`t(lang, zh, en)` 只有中/英二元（`:56-61`）；设置页语言下拉遍历 `Lang::all()`（`ui/settings.rs:1404-1416`）。→ **功能确实缺，不是“文档旧了”**。
- **收益/边界（最终）**：12 语种词表与全 UI 接线已上线：UI 生产段裸中文 **191 → 0**，词表 12 份各 162 key；官方 162 key 之外的新增文案在 10 语种回退英文、zh-TW 回退简体（有意兜底，非机器猜译）；外围非界面中文残余 160 条（64 条未接线）与无真实 GUI 截图复验为已知限制（见 `CHANGELOG.md` v0.4.0 与 `docs/I18N.md`）。
- **证据**：`final\i18n_20261217\I18N_REPORT.md`、`final\omission_audit_20261217\GIT_OMISSION_AUDIT.md` §3.2（L71-72）、`final\omission_audit_20261217\USER_DELIVERABLE_OMISSION_AUDIT.md`（U01/U02）、`CHANGELOG.md` v0.4.0。
- **结论（已关闭）**：i18n 自测 127+6 passed；独立 S4 复审（request-path）**PASS / P0=0**；P1 文档建议（README 行话/规则数方向/链接）已吸收进 2026-12-18 README 文档更新；已随 v0.4.0 发布，README/CHANGELOG/Release notes 已按 12 语种现状更新，不再有“未接入/仅中英两种”的旧描述。

## 2. 自更新（selfupdate）

- **状态（15:40 更新）**：**已以 `cand/selfupdate-v0.4.0-20261217@7b5ae26` 合入 v0.4.0**（独立 S4 `SELFUPDATE_S4_INDEPENDENT.md`：PASS-WITH-RISK / 0 blocker；产品确认默认 `Prompt` 启动约 10s 后 GET GitHub、只检查/下载/校验/暂存、不自动替换/重启）；以下为合入前 15:08 审计快照原文。
- **分支/commit（15:08 快照）**：
  - `feat/github-selfupdate@a5940f5`（base `437cd8b`，v0.2.0 之前；8 文件 +3278/−166）：默认源 `api.github.com/repos/wlfzsd/ZEN-RS/releases/latest`；`Automatic` 策略自动流式下载 → SHA-256（资产 `digest` 优先，否则 `SHA256SUMS`）校验 → 暂存 `updates\<version>\staged.json`；`Prompt` 只检查；**不自动替换 exe / 不重启**。实施报告自测：core 21 + net 17（mock HTTP）；`zen-net` 全量 314 passed；GUI 测试未运行（仅编译）。详见 `final\selfupdate_20261217\SELFUPDATE_IMPLEMENTATION_REPORT.md`。
  - `cand/selfupdate-v0.4.0-20261217`：基于 `b5e8464` 的重基候选。审计早期为 `86ef7d6`；15:04 推进到 **`7b5ae26`**（`fix(selfupdate): make 0.3.0 test fixtures version-independent and refresh docs`；`b5e8464..7b5ae26` 2 commits，9 文件 +3312/−173）。worktree `worktrees\zen-rs-selfupdate-rebase`（另一 detached `zen-rs-selfupdate-s4`）。`final\omission_audit_20261217\selfupdate_port\`、`s4_selfupdate\` 中其它 agent 的移植/独立复验仍在进行（15:08 仅见日志/raw 证据，未见最终报告）。
- **master 真实状态**：仅有只读检查侧（`zen-core/src/update.rs:1-12`；`zen-net/src/app.rs:503-507` 明确“不做下载/校验/替换 exe”）；默认 `update.manifestUrl` 为空、无 UI 入口、无手动检查按钮（`config.rs:1813` 无调用者、`ui/mod.rs:77` 无 push 点）；启动 10s 检查仅在策略允许且配置了 manifest 时运行（`app.rs:824-845`）。→ **自动下载/校验/替换确实缺**；“只读检查”只是默认关闭的隐藏能力（README/CHANGELOG 已按此改写）。
- **结论（已关闭）**：独立 S4（`SELFUPDATE_S4_INDEPENDENT.md`）**PASS-WITH-RISK / 0 blocker**；产品确认默认 `Prompt` 启动约 10s 后 GET GitHub、只检查/下载/校验/暂存、不自动替换/重启；已以 `7b5ae26` 合入并随 v0.4.0 发布（默认 `Prompt` 联网、不走系统代理、重定向/尺寸上限等限制见 `CHANGELOG.md` v0.4.0 与 `docs/SELFUPDATE.md`）。
- **证据**：`SELFUPDATE_IMPLEMENTATION_REPORT.md`、`SELFUPDATE_S4_INDEPENDENT.md`、`GIT_OMISSION_AUDIT.md` §3.2（L69-70）、`USER_DELIVERABLE_OMISSION_AUDIT.md`（U05）。
- **结论（已关闭）**：已合入并随 v0.4.0 发布；README/CHANGELOG 已更新为“检查 + 下载 + SHA-256 校验 + 暂存，不自动替换/重启”，不再有“未接入/仅只读检查”表述。

## 3. `opt/load-20261217`（load-opt）

- **状态**：旧分支 `opt/load-20261217@fbe7a65` 整体未合入；其安全子集 **O2-only（`4c04bac`）已 cherry-pick 入 v0.4.1（`484341a`）**；**O1a（`cb7ca87`，零拷贝 scan）未合入·待证（待干净 ABBA）**；分支保留。
- **O2-only（已合入 v0.4.1：`4c04bac` → `484341a`）**：仅 `crates/zen-rules/src/networkrules.rs` +130/−13；`apply_badfilters` 只读扫描按 chunk 并行、按原索引顺序收集（规则数 ≥8192 且线程 >1）；default-on，`ZEN_BADFILTER_PARALLEL=0` 回退串行、`ZEN_BADFILTER_THREADS=1..64` 可调；**不改规则集/裁决/计数**（33k 语义全等）。独立 S4（`S4_LOADOPT_SAFE_VERIFY.md`）：**PASS-WITH-RISK / 0 blocker**（582 passed/0 failed/16 ignored、workspace check rc=0）；finalize −3.9%～−8.9%（实现方口径；bench r4_o2 初步 −9%～−11%），total −0.2%～+0.7%；热路径无稳定回退（`r4_o2b` bare_x mean +1.3%、p99 略高，Lead 判“负面不大”）。未测 87 万规则/长稳/33k 以外规模。
- **O1a（未合入·待证）**：`cb7ca87`（+68/−17，3 文件；`scan_stream_ref` 零拷贝扫描，保留 `network_index`）；soak load −10.5% 但热 ABBA 被外部 diag 污染、无干净证据 → 本轮不合入。
- **旧候选 `opt/load-20261217@fbe7a65`**（4 文件 +387/−40；零拷贝扫描 + 去 `network_index` + 并行 badfilter 扫描 + load/commit profile 探针）。
- **收益**：独立 ABBA：load **−94.36 ms / −10.26%**（p=0.0022）、finalize −19.66 ms/−4.90%、total −114.01 ms/−8.63%、live 200.825 MiB 持平、private_ws −3.93 MiB。
- **代价/边界**：官方 33k n=4 形状：full_x 均值 **+2.77%**（q1 +2.61 / q2 +2.93）、p50 +1.86%、p95 +3.65%、**p99 +6.39%**；hit p95 +3.78%/p99 +5.65%；warm +5.98% → **未过“匹配速度不变或更快”门，不默认合入**。
- **证据**：`final\mem_round3_20261217\LOAD_SPEED_OPT_20261217.md`、`LOADOPT_INDEPENDENT_CHECK.md`、`LOADOPT_HOTPATH_VERIFY.md`；`GIT_OMISSION_AUDIT.md` §3.2（L73）；台账 §25（L480）。
- **建议**：交用户拍板（接受启动收益换请求回退 / 拆 O1 定位 / 放弃）；若用户不接受回退则不合入。另：Release notes 所写 `8786428` 不存在，正确 commit 为 `fbe7a65`（已在 CHANGELOG 勘误）。

## 4. E1 raw v2 / v3（规则原文块压缩）

### 4.1 E1 raw v2 — 已实现·未合入·仅“默认 off 可选档”经 S4 PASS-WITH-RISK

- **分支/commit**：`cand/e1-raw-v2-20261217@8ed68ce`（8 文件 +835/−49；`= cand/e1-hotview` tip；base `?` 见报告）。
- **收益**：33k live heap **210,573,909 → 176,935,470 B（−33.64 MB，−15.975%；204.60 B/条）**；语义成立（独立 `8/8` 形状 parity 全等；`E1_RAW_V2_HOTPATH_VERIFY.md`）。
- **代价**：S4 R3 PASS-WITH-RISK / 0 blocker，**仅 default-off**（默认 on 未过门）：full_x 均值 **+1.73%**、p50 +2.80%、p95 +2.34%、p99 +2.25%；`res_hit` +1.66%/+2.14%；bare −0.18%/−6.05%；warm full +5.44%、bare warm +14.47%/p99 +19.2%；finalize **+50–108 ms**。
- **证据**：`final\mem_round3_20261217\E1_RAW_V2_REPORT.md`、`E1_RAW_V2_HOTPATH_VERIFY.md`、`final\mem_round3_20261217\S4_R3_E1RAW_V2_VERIFY.md`；`GIT_OMISSION_AUDIT.md` §3.2（L76）；台账 §25（L479）。
- **建议**：**不合入默认路径**；是否提供 `default-off` 可选档由用户裁决（若用户接受“默认关、手动开”及 warm 回退）；不写成“可省 33 MB”的营销。

### 4.2 E1 raw v3 — 实验分支·未合入·不 default-on

- **分支/commit**：`cand/e1-raw-v3-20261217@3fb6324`（8 文件 +1209/−53；14:06 冻结；14:27 终审）。**发布后定稿**（13:44 发布时尚未定稿）。
- **收益**：pre-warm live 203.85→170.78 MB（−33.07）；post-warm 218.91→188.40 MB（**−30.50 MB，−13.94%**；254.07→218.79 B/条；bare −30.51、res −32.14）；private −10.64~−11.20%、WS −10.44~−11.05%；8/8 parity 全等；G3：res_hit finalize +29.95 ms。
- **代价/阻断**：**G2 FAIL**：full_x 均值 **+1.20%**/p99 **+3.92%**、bare +1.84%/p99 +6.61%、warm +6.37%/warm p99 +11.01%；**G4 R1 未修**：`with_block_borrow` 在 TLS-hit 重入 `RefCell` panic（`text_arena.rs:891`；default-off 生产点不可达、default-on blocker）。
- **终审**：`final\e1v2_opt_20261217\E1_V2_V3_AUDIT.md` v1.2（14:27/14:41）：**不 default-on、本轮不合入、默认 off、留实验分支**；R1 待 v3.1。
- **证据**：`E1_V2_V3_AUDIT.md`、`final\e1v2_opt_20261217\E1_RAW_V3_INDEPENDENT_ABBA.md`、`S4_V3_E1RAW_VERIFY.md`、`GIT_OMISSION_AUDIT.md` §3.2（L77）、台账 §27。
- **建议**：不进入 v0.4.0 默认路径；若继续，先修 R1 + 重过 G2（或由用户明确接受 +1.2~1.8% mean / p99 +4~6.6% 换 −30.5 MB）；否则留档。

## 5. leaf_off（P1-a leaf_off-only）与 P1-a 树列压缩

- **leaf_off**：`cand/p1a-leafoff-20261217@f72c479`（3 文件 +368/−38；`COL_CHECKPOINT_STEP` 16→8 的 leaf_off-only 档）：16/16 ABBA：full_x 均值 **+7.59%**、p50 +7.14%、p95 +6.36%、p99 +8.48%、hit +7.51%、true_miss +9.24%、res_hit +5.71%；live −3.45 MB（243.5→239.5 B/条）→ **否决**（延迟回退过大）。证据：`final\mem_round3_20261217\LEAFOFF_REPORT.md`、`LEAFOFF_HOTPATH_VERIFY.md`、`S4_R3_LEAFOFF_VERIFY.md`；台账 L478。
- **P1-a 树列压缩（step16，`cand/p1a-20261217@678022e`，3 文件 +365/−38）**：live −10.32 MB（210.57→200.25 MB），但请求 mean/p50/p95/p99 约 **+11–14%**；32B＋P1-a 组合 live −17.06 MB / 223.77 B/条（可加性成立）仅数据点，因继承 P1-a 延迟回退**不推荐默认合入**。证据：`P1A_INTEGRATION_REPORT.md`、`COMBINED_32B_P1A_VERIFY.md`；`GIT_OMISSION_AUDIT.md` §3.2（L74）；CHANGELOG v0.3.0「未合入 / 未做」。

## 6. B05（`$cookie` / CSP / 权限 / removeparam 目标域联动）— 用户未授权

- **分支/commit**：`feat/parity-gaps@20cab6c`（5 文件 +671/−28；`domain_target_link_test.rs` 463 行；另 `integration/cookie-base@2690a06`、`verify/b05@4288878` 为等价/验证分支）。**base 为 12-16 旧基线，非 `b5e8464`**。
- **内容/影响**：`$cookie` / CSP / permissions / removeparam 目标域联动；会改变实际改写结果（约 76 行 applied/redirected 不同；用户未明示授权）。
- **证据**：`final\COOKIE_BASE_REPORT.md`、`final\verify_opt\B05_PREREQ_VERIFY.md`、`final\engine_opt\cookie\COOKIE_INDEX_REPORT.md`；`GIT_OMISSION_AUDIT.md` §3.2（L89-92）；台账 §24。
- **建议**：等用户明确授权后再评估重基/合入；未授权保持不合入。`opt/cookie-index@09a9e8f` 含未授权 B05，整支不可合（`$cookie` 精确名索引部分已由 T1 去 B05 后合入 v0.2.0）。

## 7. tree-alt / raw-alt（进一步大砍内存的模型研究）— 研究级，未原型

- **tree-alt**：仅模型与集合探针，**无 Rust 产品原型**：H1 理想 22.63 MB / 现实 u32 18.85–20.95 MB；DAWG 11.59 / 9.98 / 8.37 MB；H1+DAWG 34.2 / 30.9 / 27.6 MB；低风险不哈希 9.36 MB；集合探针 41,031 URL / 0 mismatch。报告 `final\mem_round3_20261217\TREE_ALT_20261217.md`（48,648 B）。**建议**：用户若批准结构内存专项，先做 P0/H1 probe；未授权不立项、不承诺。
- **raw-alt**：仅算术/小探针：A1 mmap 模型 live/private −40.64~−40.89 MB（raw 41.69→0.80 MB），但 **WS 不降（+52.47 MB）**；无 Rust 原型、延迟未测；与 E1 互斥。B 树路径重建估 −35.65 MB 未原型。报告 `final\mem_round3_20261217\RAW_ALT_20261217.md`（38,835 B）。**建议**：仅作研究档，先原型+延迟实测再议；不得写成“可省 40 MB”。
- **背景**：≤220 B/规则仍未达（v0.3.0 32B 后 235.72 B/条，差约 15.7 B）；`final\official_compare_20261217\OFFICIAL_COMPARE_20261217.md` 的判断是“无已证低风险路径”，继续大砍需用户改目标/另授权结构内存专项。

## 8. m00900 HEAD-abort（不透明 HEAD 探测传输层断连）

- **来源**：用户 m00900（12-16 19:33）要求：不透明 `fetch(HEAD, no-cors)` / 被拦 HEAD 探测在传输层断开。
- **审计快照（14:50）**：实现只在主 checkout `zen-plus-rs` 的 3 个未提交文件里（`mitm.rs` +26/−19、`server.rs` +144/−7、`tests/proxy_smoke_test.rs` +175；共 +345/−26）；**不在 master/任何分支/悬空对象**；完整 diff 备份 `final\omission_audit_20261217\raw\main_checkout_head_abort.patch`（20,480 B，sha256 `e187bab7…`）。详见 `GIT_OMISSION_AUDIT.md` §0.4/§4.1 与 `USER_DELIVERABLE_OMISSION_AUDIT.md` U00。
- **最新状态（15:40 更新）**：**已以 `cand/head-abort-20261217@7645bb9` 合入 v0.4.0**（`release/v0.4.0` → `master`）；移植报告见 `HEAD_ABORT_RESCUE.md`（zen-net lib 304/0/2、proxy_smoke 3、mitm_alpn 13；7 CASE 探针 PASS）；独立 S4（s4-reqp）在合入时仍在跑，结果以 Lead 通报为准。以下为合入前 15:08 快照原文。
- **建议**：完成 `cargo test -p zen-net` + S4 后作为 v0.4.0 候选；合入前不要假设已修；原主 checkout 在确认前勿做 checkout/switch/pull/reset/clean。

## 9. 其它已否决/被取代/研究探针（不合入提示）

| 分支/commit | 分类 | 结论 |
|---|---|---|
| `opt/buildfreeze-v2-20261217@3bffc8b` | 不合入（Lead 决策） | 33k full finalize −6.1% 但 total 仅 −1.9%、峰值 Private +3.2 MB；台账 L372 |
| `opt/domain-index-fbprobe-20261217@39047f1` | 不合入（Lead 决策） | 回退变体：输出全等但 ASSETS top +96%/patterns +61%、抖动；台账 L380 |
| `opt/arch-e1@7345887` | 否决/不合入 | commit 自述 load −20~−55 ms 低于 −200 ms 估算，not for merge |
| `parity/zenplus-latest@a6eeb12` | 审计分支·裁决不合并 | G3 `trusted-*` 脚本并集 FAIL/高风险；G4 链式空闲保持 30s；G6 列表下载走上游未闭环（122 文件含 vendored 依赖；G1/G2/G5 已合入） |
| `cand/e1-raw-20261217@1c30b15` | E1 研究原型 | v1（64 KB zstd 块，off default），被 v2/v3 取代；不合入 |
| `cand/e1-prefix-20261217@de1b4e8` | E1 研究原型 | tree-prefix 64 KB zstd L9+2 MiB LRU；探针净省 primary 10.68 MB，但 hit 约 17–19 µs（≈29×）→ 仅原型，已否决 |
| `cand/e1-raw-warm-20261217@699a741` | E1 研究探针 | warm/miss 局部性 trace，结论入报告；不合入 |
| `opt/e1-load-20261217@ef296b8`、`opt/e1-load-v3-20261217@6208e98`、`verify/e1-tls-isolation-20261217@4b86138` | E1 研究/验证分支 | overlap/level3/TLS 热块验证；随 v3 未过门，不合入 |
| `mem/regex-cache@48228db`、`mem/rule-layout-20261217@c9c56da`、`mem/rule-layout-32b-20261217@f6b4e6d`、`probe/load-1a-20261217@bf4e1d5`、`mem/b2-rawtext-20261217@b937747` | 研究探针 | 结论已入报告；代码不合入（32B 已以 clean `fc4e1e6`/`6d24403` 入 master） |
| `scratch-b@5dd8725` | 已 patch-equiv 合入 | 3 commit 均已在 master 等价合入，无独有内容；可留档/清理 |
| `opt/buildfreeze-20261217@7c371d1`、`opt/domain-index-20261217@a84d72b`、`scratch/topo-int-*`、`scratch/topology-*` | 原型/草稿（废弃） | 被 clean 提交取代或空合并；不合入 |

（完整 38 个未合入分支分类/差异/cherry 见 `GIT_OMISSION_AUDIT.md` §3.2，L63-108。）

## 10. 已结项与仍待跟进（原“待补”项均已关闭）

| 项 | 结论 | 负责方 |
|---|---|---|
| ~~`feat/i18n-full-20261217`~~ | **已关闭**：以 `5cd3cb3` 合入 v0.4.0（自测 127+6；独立 S4 复审 PASS / P0=0；P1 文档建议已吸收进 2026-12-18 README 文档更新） | — |
| ~~`cand/selfupdate-v0.4.0-20261217@7b5ae26`~~ | **已关闭**：独立 S4 PASS-WITH-RISK / 0 blocker；已合入 v0.4.0 并发布 | — |
| ~~`cand/head-abort-20261217@7645bb9`~~ | **已关闭（合入）**：已入 v0.4.0；s4-reqp 独立 S4（`HEAD_ABORT_S4_INDEPENDENT.md`）**PASS-WITH-RISK / 0 blocker**，已知取舍见 CHANGELOG v0.4.0 | — |
| ~~v0.4.0 最终合并清单/版本号/发布说明~~ | **已关闭**：v0.4.0 已定稿并发布（`CHANGELOG.md` v0.4.0 节 + Release notes） | — |
| ~~v0.4.2 发布~~ | **已撤回**：2026-12-17 曾误将纯 README/文档更新作为 v0.4.2 提交并发布；2026-12-18 已删除 Release 与 tag、`Cargo.toml`/`Cargo.lock` 恢复 0.4.1。文档更新随 `master` 发布，**不升版本** | — |
| E1 v3.1（如继续） | R1 修复 + G2 重测结果（未合入、不默认启用） | E1 owner / Lead |

## 11. 证据与维护

- 本文件是**用户可见**的待裁决台账；所有“已实现/未合入/否决/待授权”判断以 15:00–15:16 快照的 `GIT_OMISSION_AUDIT.md`、`USER_DELIVERABLE_OMISSION_AUDIT.md`、`RELEASE_DOC_OMISSION_AUDIT.md` 及各候选报告为准。
- 证据根：`E:\claude综合\问题综合\Zen上游代理插件\测试临时\zen-rs-release-20261216\final\`（不随公开仓库发布）。关键报告：`e1v2_opt_20261217\E1_V2_V3_AUDIT.md`、`mem_round3_20261217\{E1_RAW_V2_REPORT,LEAFOFF_REPORT,LOAD_SPEED_OPT_20261217,LOADOPT_INDEPENDENT_CHECK,TREE_ALT_20261217,RAW_ALT_20261217}.md`、`selfupdate_20261217\SELFUPDATE_IMPLEMENTATION_REPORT.md`、`i18n_20261217\I18N_REPORT.md`、`COOKIE_BASE_REPORT.md`、`night_integration_20261217\{INTEGRATION_REPORT,INTEGRATION_S4_VERDICT}.md`、`mem_round3_20261217\{32B_FINAL_VERIFY,LEAFOFF_HOTPATH_VERIFY}.md`、`mem_verify_20261217\S4_32B_VERIFY.md`、`official_compare_20261217\OFFICIAL_COMPARE_20261217.md`、`omission_audit_20261217\*.md`。
- 维护规则：每次用户裁决/合入后由 Lead（或 owner）更新本表状态与日期；本文件只记状态、边界、证据指针，不复制实测数值细节（数值以对应报告/CHANGELOG 为准）。
