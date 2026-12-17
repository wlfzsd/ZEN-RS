# status=active | date=2026-12-17 | verified_at=2026-12-17 23:30 | depends=README.md#sha256:7c0f876de9071977,CHANGELOG.md#sha256:a58e32b1871393ed | supersedes= | scope=ZEN-RS v0.4.2 对比文档：顶部 round5 同口径更正 + §0 为 v0.3.0–v0.4.1 时点历史口径 + §1–§9 为 2026-12-16 T1/F 历史基准与源码审计 + §10 复现与证据

# ZEN-RS 与 zen-desktop 对比评测（v0.31.2）

> **口径更正（2026-12-17 round5 同口径实测）**：本文 §0–§10 中“规则数据每规则 Rust 仍高约 16.5%”“zen-desktop 的 `heap_alloc` 202.4 B/条低于 Rust 的 235.72 B/条”“不能简单说谁更省”等表述，是**引擎内部堆口径**（量具不同、规则数 864,775 vs 867,567 不同），**不能当作整进程实际内存结论**。同口径 OS 实测（2026-12-17 22:19–22:23，n=4/侧，无界面引擎）以 README “和 zen-desktop v0.31.2 的同口径实测”小节为准：T4 留存工作集 291.90 vs 427.71 MB（−31.75%）、私有提交 297.37 vs 466.87 MB（−36.31%）；装载后引擎净占用基本持平（工作集 256.93 vs 260.16 MB，−1.24%）；装载+收尾 702.2 vs 1,324.7 ms（zen-desktop 耗时约 53%）；装载期峰值 ZEN-RS 更高（374.65 vs 294.39 MB，+27.27%）。**旧“zen-desktop 内存更省 / 高 16.5%”结论作废**；本文 §0–§10 保留为历史过程与引擎内部口径记录，不得再作对外结论引用。本文历史段落中的旧称（指 [zen-desktop](https://github.com/irbis-sh/zen-desktop)）对外统一写 zen-desktop。
>
> **§1–§8 为 2026-12-16 T1/F 历史口径；v0.3.0–v0.4.1 时点口径见 §0（历史，当前对外结论以上方 round5 更正与 README 为准）；§10 为复现与证据。**

> **§1–§8 为 2026-12-16 T1/F 历史口径；v0.3.0–v0.4.1 时点口径见 §0（历史）；§10 为复现与证据。** 评测日期：2026-12-16 ｜ 对象：本仓库集成分支 `integration/verified-20261216`（引擎优化线 c1–c4 + 架构 A/C1/C2/B/A-fix + F `opt/arch-f@880eb55` + 对齐/审计修复）vs [`irbis-sh/zen-desktop`](https://github.com/irbis-sh/zen-desktop) v0.31.2（`16cbee0`，2026-12-03）；数值含独立复验干净窗（17:46–17:51，ABBA 交替）、合并后短窗复测（18:25–18:29）与 F 合入后静默 ABBA（20:09–20:11）；并补充 T1 集成分支 `integration/next-20261217`（T1 代码 `cae7606`，文档另行提交；flat-first + `$cookie` 精确名索引，不含 `$cookie` 目标域联动）上的 flat-first / `$cookie` 索引独立复验与独立基准核验（flat-first 与其它基准并发、非严格静默窗；`$cookie` 独立 ABBA rounds=1、load 14–63%，候选分支；T1 组合树独立 delta 复验 PASS-WITH-RISK（21 案对拍通过；独立基准实测 10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1：full_x finalize −10.11%/total −5.17%、latency −11.38%、live_heap −0.25%～−0.26%；≤1,800 ms/≤220 B 仍未达））
> 补充参照：官方 master `cda33d2`（2026-12-15，比 v0.31.2 多 11 个提交，其中至少 8 个代码修复）；本移植的 Go 基线 fork [`wlfzsd/zen-plus`](https://github.com/wlfzsd/zen-plus) v3.2.3（`873a144`）= 官方 v0.25.1 + 89 提交。

本文回答两个问题：

1. **ZEN-RS 有没有优化没到位的地方？** 有：集成分支已把旧基线真实 Script 请求匹配的 **3.25×** 差距消掉（约 0.89–0.91× 官方），剩余差距是**装载/finalize**（arch2 2,065 ms → F 合入后 1,840.5 ms vs 684.9 ms；目标 ≤1,800 ms 未达）与**每规则内存**（244.02 B/规则，目标 ≤220 B 未达）；源码级还有 zstd 窗口/解码器复用等功能差距；T1 的 flat-first 独立复验在 F 基线上再降 finalize −106.90 ms（−11.45%）、total −6.46%（同窗 1,870.13→1,749.40 ms，非 1,840.5 窗；独立基准复核 usable −10.82% / −2.59%）、每规则 244.03→243.38 B，≤1,800 ms 仍未稳达、≤220 B 仍未达；`$cookie` 精确名索引独立 S4 在候选分支使 33k/5k cookie 形状延迟 −53%～−79%（`full_nosite` −10%～−20%、`bare` −7%～−16%）；T1 组合树独立 delta 复验 PASS-WITH-RISK（对拍通过；独立基准实测 full_x finalize −10.11%/total −5.17%、latency −11.38%、33k cookie 延迟 −51%～−74%（res_miss −66.43%）、5k true_miss −66.00%/res_hit −79.40%、live_heap −0.25%～−0.26%；10 形状、37 strict 行、1 quad、单机；≤1,800 ms/≤220 B 仍未达）。
2. **可直接用于项目介绍的数字结论**（必须带口径限定）：见文末「可直接引用的结论」。

---

## 0. v0.3.0–v0.4.1 时点口径（历史；当前对外结论以顶部 round5 更正与 README 为准）

> **本节是 v0.3.0–v0.4.1 时点的历史口径**（不是当前对外结论；当前以顶部 round5 同口径更正与 README 为准）；§1–§8 保留 2026-12-16 独立复验/合并后短窗/F 静默 ABBA 与 T1 flat-first/`$cookie` 索引的详细过程与原始表，**全部是历史窗口，不是 v0.3.0 数字**，不得与本节跨窗相加/相减。§9 的"可直接引用"亦已标为 T1/F 历史。
>
> 组成：**v0.3.0 = v0.2.0（tag `5685080`，其父 `333b6e5`）+ 夜间 6 项（`integration/night-20261217@7b10d57`）+ Rule 40B→32B（`fc4e1e6` + R1 `6d24403`）+ 发布文档 `b5e8464`**。官方参照：`irbis-sh/zen-desktop` v0.31.2（`16cbee0`）。官方同窗数据 = 2026-12-17 01:11–01:12 official-vs-T1 ABBA（`final\official_compare_20261217\OFFICIAL_COMPARE_20261217.md`）；**同窗 official-vs-v0.3.0 ABBA 尚未补测**——下表中 v0.3.0 对官方的比值一律为**跨窗推算**。

| 维度 | 官方 v0.31.2 | v0.3.0 实测 | 口径与判读 |
|---|---:|---:|---|
| 匹配均值（33k full_x） | 103.83 µs（01:11 同窗；p50 62.95 / p95 315.9） | **70.19 µs**（base 82.60 → −15.0%；p99 未测） | 夜间 6 项组合 ABBA：base `5685080`→night `7b10d57`，单 quad、n=2/臂、28/28 strict；S4 独立复验 −12.01%（p50 −16.97%、p95 −8.32%）；**同窗 T1 82.53 vs 官方 103.83 = 0.795×（−20.5%，吞吐≈1.26×）**；**v0.3.0/官方 ≈0.68× 为跨窗推算** |
| 装载+finalize（33k full_x，11 文件 / 52.4 MB） | 727.4 ms（load 639.1 + finalize 88.3；01:11 同窗） | **1,280.1 ms**（**finalize 391.1 ms**）；base 1,747.6 / finalize 832.2 → total −26.7% / finalize −53.0% | 夜间 ABBA 单 quad、n=2/臂；S4 独立：finalize −50.91%、total −25.44%；**跨窗推算** total ≈1.76× 官方（仍慢约 0.55 s）；同窗 T1 1,751.1 ms = 2.41× 官方；finalize 391.1 vs 官方 88.3 ms ≈4.4×（阶段口径不同，仅量级参考）。此前 ≤1,800 ms 参考线：夜间组合 1,280.1 已低于该线，但 n=2 方向性证据，目标是否正式关闭由 Lead/发布口径定 |
| 规则数据 live heap / 每规则（33k） | `heap_alloc` 167.5 MiB ≈202.4 B/规则（口径不同） | **203.84 MB / 235.72 B·条⁻¹**（v0.2.0 210.49 MB / 243.41 B → −6.74 MB / −7.80 B，−3.20%） | 32B 独立 ABBA（`32B_FINAL_VERIFY.md`）：base 210.58→cand 203.84 MB；S4 独立 210,580,178→203,838,787 B（−3.20%）；**≤220 B 未达**（差约 15.7 B）；旧口径“规则数据每规则 Rust 仍高约 16.5%”已作废（跨量具、跨规则数，不能相减，不能当实际内存差距）；同口径留存以顶部 round5 更正为准 |
| app 进程层（32B） | — | 稳态 private −0.20 MiB、idle WS −0.76 MiB（n=3/臂，±1.5 MiB 噪声内）；PeakWS −2.16 MiB、PeakPaged −0.35 MiB | **OS 进程层差在噪声内：不得宣称 app 省 2.7/6.4 MiB**；只证 live heap 省 6.74 MB、OS 不升高、峰值略低 |
| 夜间 6 项其它 | — | 33k full_x private WS 266.3→264.1 MB；live≈210.5 MB 持平；响应四形状均值 none −50.3%、hit −30.3%；注入 ASSETS real 104.4→19.8 µs（5.26×） | `final\night_integration_20261217\INTEGRATION_REPORT.md` §4；live 收益来自 32B 而非夜间项 |

**边界（v0.3.0）**：夜间 6 项：单 quad、n=2/臂、28/28 `compiler_seen=0`（strict）；未测 p99、峰值内存、长稳、真实 app/浏览器 e2e、全 workspace 全量测试；5k load +5.6% 未定性；S4 独立 PASS-WITH-RISK / 0 blocker（`INTEGRATION_S4_VERDICT.md`），`zen-rules`+`zen-filter` 64 target `615 passed / 0 failed / 17 ignored`。32B：四形状延迟 full_x +0.32%、true_miss +1.47%、res_hit +2.02%、hit 首批 +2.27%（追加 hit-only −4.91%），CI 均跨 0（放宽窗 ABBA，n=4/臂，CPU 34–63%，preliminary）→ **无一致回退、不作更快宣称**；2 GiB 规则上限、>125 来源 filter spill、1 MiB 级真实规则回退仅合成单测/静态审阅覆盖（33k 语料 max_raw_len 23,054 / max_pattern_end 5,424 → 零回退零 spill）；11 形状 TSV 逐字节同、`393+121` 测试通过（`32B_FINAL_VERIFY.md`、`S4_32B_VERIFY.md`）。v0.3.0 未重跑真实浏览器整轮 / 八项验收 / soak / 87 万配置 24h。历史缺口变化：zstd 8 MiB 窗口上限已在 v0.2.0 合入（见 CHANGELOG v0.2.0）；§6.3 相关行是 12-16 T1/F 状态。

**v0.3.0 可直接引用的结论**（带限定）：
1. 同 33k 语料/同请求头，官方 v0.31.2 均值 103.83 µs（01:11 同窗）；同窗 T1 82.53 µs（约低 20.5%，吞吐≈1.26×）；v0.3.0 夜间 6 项组合均值 **70.19 µs**（比 base 82.60 低 15.0%）；**v0.3.0 相对官方 ≈0.68× 为跨窗推算，不是同窗对照**；32B 对四形状无一致回退、不作更快宣称。
2. 同语料装载+finalize：官方 727.4 ms（同窗），同窗 T1 1,751.1 ms（2.41×）；v0.3.0 为 **1,280.1 ms**（finalize 832.2→**391.1 ms**，−53.0%；total −26.7%）；**跨窗推算**仍约为官方 1.76×（慢约 0.55 s）；此前 ≤1,800 ms 参考线已被夜间组合数值越过，但为单 quad、n=2/臂方向性证据，同窗 official-vs-v0.3.0 未测。
3. 32B 把规则数据 live heap 从 210.58 降到 **203.84 MB**（243.51→**235.72 B/条**，−6.74 MB/−7.80 B）；**≤220 B 未达**（差约 15.7 B）；app 进程层 OS 内存差在噪声内（private −0.20 MiB、idle WS −0.76 MiB，n=3/臂），**不得宣称 app 省 6.74 MB**；旧口径“规则数据每规则仍高于 `heap_alloc`（202.4 B，口径不同）约 16.5%”已作废（跨量具，不能相减）；同口径留存见顶部 round5 更正。
4. 判定一致性：夜间 7 形状 parity PASS（请求 TSV/verdict/detail 同基线、响应 APPLIED diff=0）；32B 11 形状 TSV 逐字节同；规则数 864,775、parse_errors 2,389、dedup 101,198 不变；B05 未合入。
5. 未合入/待裁决候选统一台账见 `docs/PENDING_DECISIONS.md`（i18n、selfupdate、opt/load-20261217、E1 raw v2/v3、leaf_off、B05、tree-alt/raw-alt、m00900 HEAD-abort 等）——均为“未合入/已否决/待授权”，不得写成已支持或已发布。

---

## 1. 结论速览（T1/F 历史窗口；v0.3.0 见 §0）

| 维度 | 官方 v0.31.2 | ZEN-RS 旧基线 `e445f3e` | ZEN-RS 集成分支 | 判读 |
|---|---|---|---|---|
| 匹配均值（33k full_x，同 URL/同请求头，3 轮 × 33,303 = 99,909 样本，干净窗 R1） | **106.85 µs**（区间 99.4–107.5） | **347.59 µs**（331.9–354.4） | c4 101.50 µs；arch2 `c438074` **97.52 µs**；合并后短窗 90.1–90.6 µs | 旧基线约为官方 **3.25×**；c4 **0.950×**、arch2 **0.913×**；合并后短窗约 **0.89×**（单窗/单次，不是稳定常数） |
| p50 / p95 / p99 | **65.3 / 323.3 / 未采集 µs** | 305.9 / 646.2 / 未采集 | c4 70.5 / 258.9；arch2 71.2 / 252.7 | c4 p50 1.08×、p95 0.80×；arch2 p50 1.09×、p95 0.78×；尾部已优于官方，中位略高 |
| 裸 GET（bare 33k）均值 | **89.30 µs**（p50 51.65） | **116.91 µs**（1.31×） | c4 57.42 µs；arch2 56.55 µs（**≈0.63×**） | 空条件基线仅示意；合并后短窗复测见 §3.2 |
| 装载 + finalize（同语料 11 文件 / 52.4 MB） | 684.9 ms（旧窗 607.2 + 77.8；短窗 1,083.7 + 80.9） | **2,687 ms**（1,011.2 + 1,676.1；抖动 2,396–2,687） | **2,065 ms**（arch2；953.2 + 1,111.8）→ **F 合入后 1,840.5 ms**（静默 ABBA 均值：919.5 + 921；单跑 1,755–1,926；同窗 `766a3bd` 语义 base 2,116.5，finalize −20.1%） | arch2 相对 base −23%（base 抖动大）；**目标 ≤1,800 ms 未达**；F 已合入、E1 未合、1b-B 待评估；flat-first 独立复验（F 基线→flat-first，非严格静默窗）：finalize −106.90 ms（−11.45%）、total −6.46%（933.28→826.38 / 1,870.13→1,749.40 ms；独立基准复核 usable −10.82% / −2.59%）；≤1,800 ms 仍未稳达 |
| 引擎内存（3 轮后） | WS **408.3–410.1 MiB** / 私有 441.6–443.5 MiB（独立复验 R1 窗；合并后短窗 clean_ab 实测 WS 404.9–407.1 / 私有 441.9–444.7 MiB；`heap_alloc` 稳定 167.5 MiB） | live heap 232.56 MB（221.8 MiB）；WS 287.3–289.5 MB；268.9 B/规则 | **F 合入后 live heap 211.0 MB（201.3 MiB，−9.27%；arch2 210.50 MB，F +0.5 MB）**；WS 256.5–257.9 MB（arch2；F 独立窗相对同窗 base −10.3%）；**244.02 B/规则**（arch2 243.42 B；F +0.6 B） | 目标 ≤220 B **未达**（eager 回放 265.8 B）；F 已合入、E1 未合、1b-B 待评估；L/D1/E 未落地；与官方口径/进程模型不同，不能简单说谁更省；flat-first 独立：live 201.25→200.72 MiB、每规则 243.38 B（≤220 B 仍未达）；`$cookie` 索引内存仅实施方自测（约 25–35 KB 估算/噪声内，未独立） |
| 拦截判定（blocked） | 5,559 | 5,560 | 5,560（合并后不变） | 官方项全部覆盖；Rust 仅多 1 条（`translate.googleapis.com/element/log`） |
| 改写/重定向（R / redirect） | 899 | 901 | 901（合并后不变） | 交集 899；Rust 仅多 2 条（`ssl.p.jwpcdn.com/.../googima.js`） |
| 稳定性 | 引擎 0 errors；90s 代理 soak 0 errors；**完整 GUI 未运行** | 引擎 0 errors；90s 代理 soak 0 errors；历史长稳见 §5 | 合并后及 F 合入后 9 档 33k/5k TSV 与 base/arch2 **逐字节相同**（SHA-256 全同） | 无同条件 GUI 长稳对照；90s soak 两侧均稳定，不能判泄漏或吞吐优劣；flat-first 独立复验 33k full/bare TSV 与 F 基线逐字节相同；`$cookie` 索引独立 S4 21/21 案 ON/OFF 逐字节一致（12/12 决策、74/74 探针）；T1 组合树 9 档/21 案独立对拍已通过（9/9 与 F 基线逐字节相同、21/21 ON/OFF 同）；10 形状/37 strict 行（35 槽位两臂 n=2、3 形状 base n=1；1 quad、单机）：full_x finalize −10.11%/total −5.17%、latency −11.38%、live_heap −0.25%～−0.26% |
| `$cookie` 精确名反查索引（独立 S4 候选分支 + T1 组合树独立基准；10 形状、37 strict 行、3 形状 base n=1） | 官方 harness 无 Cookie/响应形状 | — | 33k：`full_cookie_true_miss` 231.70→89.28 µs（−61.5%）、`full_cookie_hit` 207.36→97.16 µs（−53.1%）、`res_cookie_hit` 291.79→107.98 µs（−63.0%）、`full_nosite` −19.5%、`bare` −7.4%；5k：−68.8% / −61.6% / −78.8% / −9.6% / −15.6% | 非真实浏览器流量；响应侧为构造 Set-Cookie 形状；ABBA rounds=1、load 14–63%；独立基准复核同向（33k 关键形状 −55.6%～−75.8%、5k −61.4%～−80.3%，每臂 n=1–2 仅作辅助）；T1 组合树独立基准（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）：33k true_miss 230.38→94.40 µs（−59.02%）、hit 201.16→97.61（−51.48%）、res_hit 309.70→79.26（−74.41%，base n=1）、res_miss 179.45→60.23（−66.43%）；5k true_miss 229.54→78.04（−66.00%）、hit 199.12→78.72（−60.47%）、res_hit 311.00→64.07（−79.40%）、res_miss 174.80→48.16（−72.45%）；10 形状全部有 strict 配对 |

**一句话**：在**同一语料、同一 URL、同一请求头（script + cross-site）**下，集成分支把旧基线匹配的 **3.25×** 差距消掉（同窗官方 106.85 µs、旧基线 347.59 µs、c4 101.50 µs、arch2 97.52 µs ≈ **0.91×**；合并后短窗 90.1–90.6 µs vs 官方 101.8 µs ≈ **0.89×**；bare 约 **0.63×**），判定与官方几乎一致（blocked 差 1、改写差 2，均为 Rust 更严）；剩余差距是装载+finalize（arch2 2,065 ms → F 合入后 1,840.5 ms vs 684.9 ms，目标 ≤1,800 ms 未达）与每规则内存（244.02 B，目标 ≤220 B 未达）；TLS/HTTP2 指纹、单跳上游代理、规则树结构、单进程形态等方面领先；T1 的 flat-first 独立复验再降 finalize −11.45%（同窗 933.28→826.38 ms）、total −6.46%（独立基准复核 usable −10.82% / −2.59%），每规则 243.38 B；`$cookie` 精确名索引在候选分支独立 S4 使 33k/5k cookie 形状延迟 −53%～−79%（`full_nosite` −10%～−20%、`bare` −7%～−16%）；T1 组合树独立 delta 复验 PASS-WITH-RISK（对拍通过；独立基准 full_x finalize −10.11%/total −5.17%、latency −11.38%、live_heap −0.25%～−0.26%，10 形状、37 strict 行；35 槽位两臂 n=2、3 形状 base n=1；≤1,800 ms / ≤220 B 仍未达）。

**口径与边界**：单机、各自单进程；**R1 为独立复验 full_x 正向干净窗**（17:46–17:51，load 23–49，official→base→c1→…→arch2→cand→offcand，3 轮；R1 反向轮 17:51 起被 arch 编译风暴污染、官方 r2 均值 345.10 µs，作废且 ABBA 中止）；**R2（17:58–18:05）的 bare 正/反两轮（17:58–18:01）为 clean 段、被 §3.2(b) 引用**，5k rep1 干净、rep2 后 3 档 18:04:35 起被污染不用；full_x 的双向 ABBA 由合并后短窗 2 轮（18:25–18:29）补足，另有优化器 clean mini（17:38–17:45）与 R1 互证；官方臂 load+finalize 用其 `load_ms`/`finalize_ms`（口径与我方 diag 不同）。**绝对 µs 随窗口漂移**：官方 99.41→106.85（+7.5%）、base 331.9→347.59（+4.7%），故给区间与同窗相对 Δ，不写“稳定常数”；R1 正向顺序（official→base→c1→…；base 先于优化臂）对后跑者不利。优化线逐级对照（base→c1→…→c4）与交叉核对（优化器独立窗：官方 107.49、base 354.43、c4 102.44 → c4/official 0.953×、base/official 3.30×）方向一致。合并后短窗复测（18:25–18:29，2 轮，official/arch2/集成）单独列于 §3.2。两侧 harness 不同（官方源码内嵌 benchmark 壳，Rust 为独立 match-only harness），计时区间均只覆盖匹配（Rust 预建请求、cache-cold 可能偏悲观）；官方完整应用不能无副作用运行（`-start` 会装 CA、写系统代理），故无官方 GUI 内存/长稳对照。**未做逐请求 profile**；优化收益已由 c1–c4 逐级对照定位到各提交，但未按规则归因。**F 合入后**（`opt/arch-f@880eb55`，merge `8f6e8c2`）只改装载/finalize，未重跑匹配 ABBA；其独立静默 ABBA（20:09–20:11，full/bare 各 2 轮/臂，`cargo_procs=0`）用于装载/finalize 与内存（§3.3/§4.1），延迟 p50/mean 同窗无回退；E1 未合、1b-B 待评估。T1 增补（2026-12-16）：flat-first 独立 ABBA 与其它基准并发（非严格静默窗）；`$cookie` 独立 S4 ABBA rounds=1、load 14–63%（候选分支，非 T1 组合树）；独立基准复核（ABBA 终稿）区分 usable / strict-alone 口径，部分形状每臂 n=1–2；所有 T1 组合树数值/对拍以独立复验/独立基准终稿为准（测试/对拍与独立基准均已落盘：10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1；full_x finalize −10.11%/total −5.17%、latency −11.38%、live_heap −0.25%～−0.26%；≤1,800 ms/≤220 B 仍未达）；无真实浏览器/app 级/长稳/Go 同装置。

---

## 2. 方法与样本

- **机器**：同一台 Windows x64 开发机（18 逻辑核）；引擎测量含三组窗：**独立复验干净窗**（R1：full_x 正向 17:46–17:51，load 23–49；R2：bare 正/反两轮 17:58–18:01 与 5k rep1 属 clean 段；R2 的 full_x 反向轮与 5k rep2 后 3 档受编译风暴污染作废），**合并后短窗** 18:25–18:29（official / arch2 / 集成，33k full_x 与 bare 各 2 轮，load 低），以及 **F 合入后静默 ABBA** 20:09–20:11（F-base `766a3bd` 语义 vs F `880eb55`，full/bare 各 2 轮/臂，`cargo_procs=0`，用于装载/finalize 与内存）；**flat-first 独立复验**（与其它基准并发、非严格静默窗）、**`$cookie` 索引独立 S4 ABBA**（rounds=1、load 14–63%；候选分支）与**独立基准复核**（ABBA 终稿，usable/strict-alone 口径）见 §3.3–§3.4 注。旧窗 12:45–13:05 的数字（102.39 µs 等）仅保留在 §3.1/§7 作历史参照。90s soak 在 12:50–12:53。
- **语料**：`corpus-app11`，11 个缓存文件，52,430,086 B（manifest sha256 `573a7760…`）；URL 集 33,303 条（5,831,843 B，sha256 `ca1305ce…`）。
- **规则规模**：官方 stored 867,567（primary 859,000 + exceptions 8,567）；Rust stored 864,775（primary 853,008 + exceptions 11,767）；净差 2,792（0.32%）。Rust `parse_errors=2,389`（占原始行 0.219%；官方不暴露同类计数）。
- **请求形状（关键）**：最终主对比为 **cross-site 变体**：两侧同发 `GET` + `Referer: https://example.com/` + `Sec-Fetch-Dest: script` + `Sec-Fetch-Site: cross-site` + 同 UA/Accept/Accept-Language；`$script` 与 `$third-party` 同时成立。
  - 官方原探针（no-site）：只有前 5 项、无 `Sec-Fetch-Site`；Go 的 `$third-party` 缺头时判 false，而 Rust 会回退 Referer 判 true ⇒ 两侧第三方语义不同。加 `Sec-Fetch-Site: cross-site` 后官方 blocked 5,501→5,559，与 Rust 5,560 收敛。
  - 裸 GET（Rust 无 Referer/Fetch 头、`req_type=Other`）会使 `$script`/`$third-party` 规则不触发，**不代表真实浏览**，只作空条件基线。
- **官方侧**：官方 v0.31.2 源码 + 薄壳 `cmd/zenbench`（进程内调用官方 `networkrules`/`filter`/`asset` 生产引擎）；cross-site 变体仅在 bench 副本给探针加 `Sec-Fetch-Site` 后重建（官方源码未改）。
- **Rust 侧**：diag harness 自 `crates/zen-filter/examples/parity_engine.rs` 复制并改为 S-only + 同头 + match-only 预建请求（**仓库源码零改动**；集成分支用同一份 harness，仅把依赖路径指向集成分支 worktree，源码 hash 不变），3 轮 99,909 样本；各臂（base `e445f3e`、c1–c4、arch2 `c438074`、集成分支 `integration/verified-20261216`）分别构建为独立 diag exe；Rust 臂 `load/finalize` 取 harness 自报。**合并后及 F 合入后 9 档 33k/5k TSV 对拍**用同一 diag exe 对 base/arch2/集成（F 合入后复跑 `finteg`）各跑一轮（1 轮，非计时目的）。
- **隔离**：官方臂为进程内引擎（不写配置/证书/系统代理）；Rust 臂 `--headless` + 独立 data/config/ca；系统快照 before/after 除时间外 **0 差异**；未启用系统代理/证书/自启动；未查杀任何既有进程。
- **未测**：真实浏览器、GUI + WebView2 内存/长稳、HTTPS 热态、87 万真实配置 24h、N（导航）同形重跑；3 条残留的规则级 trace；合并后未重建产品 exe、未重跑 soak/八项验收/真实浏览器整轮；F 合入后未重跑匹配 ABBA/soak/浏览器/产品 exe，仅跑测试（5 crates = 整个 workspace，release 1,293 项）与 9 档 TSV 对拍；集成分支测试未跑 `build.ps1 test --workspace --features zen-filter/real-rules` 包装（等价的 `-p zen-filter --features real-rules` 复跑 209 项）；T1 组合树独立 delta 复验已通过（全量测试 1,315 passed / 0 failed / 21 ignored、9 档/21 案对拍通过、PASS-WITH-RISK；独立基准已实测 10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1：full_x finalize −10.11%/total −5.17%、latency −11.38%、live_heap −0.25%～−0.26%）；T1 另在 T1-only 洁净 target 复跑独立 `-p zen-filter --features real-rules`：EXIT 0、22 段、209/0/2（23:51 E0599 系错误 cwd 遗留 target 污染，非产品失败，已关闭）；T1 未重建产品 exe、未重跑真实浏览器/GUI/soak/八项验收。

---

## 3. 匹配速度

### 3.1 探针演进：为什么裸 GET 不能作为结论（12:45–13:05 旧窗，仅历史；主对比已被 §3.2 的独立复验干净窗取代）

| 运行 | 请求条件 | mean µs | p50 | p95 | blocked | redirect/ R | 说明 |
|---|---|---:|---:|---:|---:|---:|---|
| 官方 no-site r3 | 官方原头（script，无 3p 头） | 98.46 | 58.9 | 309.8 | 5,501 | R 899 | Go 判 `$third-party` 不成立 |
| Rust bare-S | 裸 GET，无 Referer/Fetch/UA | 112.57 | 88.6 | 248.1 | 5,490 | 319 | `$script`/3p 不触发；**空条件** |
| 官方 cross-site r3 | script + `Sec-Fetch-Site: cross-site` | 102.39 | 62.0 | 306.0 | 5,559 | R 899 | 旧窗主对比（已被 §3.2 取代） |
| Rust cross-site | 同官方 cross-site 全头 | 332.56 | 288.6 | 678.8 | 5,560 | 901 | 旧窗主对比（已被 §3.2 取代） |

裸 GET 的 112.57 µs 比同头 Rust 低约 3 倍，说明该指标对请求形状极其敏感；只能说明“未触发条件规则时”的下限，**不得作为真实匹配速度**。此前基于裸 GET 得到的 15/4 blocked 差、632 条 YouTube 改写差，均为缺头造成的伪差异，已由 cross-site 结果取代（见 §4.2）。

### 3.2 主对比（同形同 3p 语义；独立复验干净窗 + 合并后短窗）

**（a）旧基线 → 优化线 → 集成分支（独立复验干净窗 R1 正向，17:46–17:51，load 23–49，33k full_x，3 轮 99,909 样本；official→base→c1→…→arch2→cand）**

| 臂 | 均值 µs | p50 | p95 | 相对官方 | 相对 base | load+finalize | WS（3 轮后） |
|---|---:|---:|---:|---:|---:|---:|---:|
| 官方 v0.31.2 | **106.85** | 65.3 | 323.3 | 1.00× | — | 684.9 ms（旧窗 607.2+77.8） | — |
| base `e445f3e` | 347.59 | 305.9 | 646.2 | **3.25×** | — | 2,687 ms（1,011+1,676；抖动 2,396–2,687） | 289.5 MB |
| c1 `fc8b3ea` `$domain` 匹配去分配 + 单遍早退 | 145.82 | 103.2 | 389.6 | 1.365× | **−58.0%** | 2,558 ms | 285.9 MB |
| c2 `977974e` 去掉调用方重复 `matches_url` | 144.17 | 97.6 | 401.6 | 1.349× | −58.5%（c1→c2 mean −1.1%、p50 −5.4%） | 2,818 ms | 294.9 MB |
| c3 `ef78230` 请求候选集精确剔除请求侧必然无改动的规则 | 101.75 | 75.0 | 253.9 | 0.952× | −70.7%（c2→c3 **−29.4%**） | 2,573 ms | 288.8 MB |
| c4 `1ff1915` 树候选先 prefilter 再 `matches_url` | 101.50 | 70.5 | 258.9 | **0.950×** | −70.8%（c3→c4 mean −0.25%、p50 −6.0%） | 2,505 ms | 286.8 MB |
| arch2 `c438074`（A+C1+C2+B+A-fix） | **97.52** | 71.2 | 252.7 | **0.913×** | **−71.9%** | **2,065 ms**（953+1,112） | 257.9 MB |
| 合并后集成（短窗 18:25–18:28，2 轮均值） | **90.35** | 65.5 | 234.6 | **0.886×** | — | 1,953 ms（1,918–1,988） | 256.7–261.9 MB |

> 注：c1 提交信息称 “full 33k −59%”、c2 称 “−4.9%”；独立复验干净窗复现 c1 为 −58.0%，c2 的 mean 仅 −1.1%（p50 −5.4% 复现），故按复验值列示。base 抖动大（load+finalize 2,396–2,687 ms），该列只作方向/量级参考；官方 load+finalize 来自其 harness 自报（口径不同）。

**（b）bare 33k（空条件基线；独立复验 R2 clean 段，17:58–18:01，正/反两轮）**：官方 89.30 µs（p50 51.65）、base 116.91（1.31×）、c1 88.20、c2 82.09、c4 57.42（0.643×）、arch2 56.55（**0.633×**），c4→arch2 −1.5%。合并后短窗复测：官方 89.07（p50 51.8）、arch2 56.56、集成 **56.02**（**0.629×** 官方；p50 36.2）。裸 GET 不代表真实浏览，仅作空条件参照，不能替代 full_x 结论。

**（c）合并后短窗复测（18:25–18:28，ABBA 正反 2 轮，load 14–42、cc0；official / arch2 / 集成）**

| 形状 | 官方均值 (r1 / r2) | arch2 均值 (r1 / r2) | 集成均值 (r1 / r2) | 集成/官方 | 集成/arch2 | 集成 load+finalize | 官方 load+finalize |
|---|---:|---:|---:|---:|---:|---:|---:|
| 33k_full_x | 101.98（101.82 / 102.13） | 91.45（89.45 / 93.46） | **90.35**（90.55 / 90.15） | **0.886×** | 0.988×（−1.2%） | 1,953 ms（1,918 / 1,988） | 932 ms（700 / 1,165） |
| 33k_bare | 89.07（89.44 / 88.70） | 56.56（56.27 / 56.85） | **56.02**（55.32 / 56.72） | **0.629×** | 0.990×（−1.0%） | 1,984 ms（1,910 / 2,058） | 699 ms（678 / 720） |

- **结论**：集成树与 arch2 同档（full_x 均值低 1.2%、bare 低 1.0%，均在噪声内），相对官方 full_x **≈0.89×**、bare **≈0.63×**；合并未改变优化语义（§4.2：9 档 TSV 与 base/arch2 逐字节相同）。
- **噪声与漂移**：R1 为正向顺序（official→base→c1→…→arch2→cand；base 先于优化臂），对后跑者不利；R1 反向轮与 R2 的 full_x 反向轮受编译风暴污染作废，ABBA 于 17:51:34 中止；bare 取 R2 clean 段（正/反两轮）；full_x 双向 ABBA 仅合并后短窗 2 轮。官方 full_x 99.41→106.85（+7.5%）、base 331.9→347.59（+4.7%）随窗口漂移；短窗官方 101.82–102.13，与 R1 的 106.85 相差 +4.6%。交叉核对（优化器独立窗）：官方 107.49、base 354.43、c3 104.32、c4 102.44 → c4/official **0.953×**、base/official **3.30×**；bare 官方 94.77、base 119.21、c3 64.01、c4 59.55。**c4/official 0.950–0.953×、base/official 3.25–3.30× 两窗一致**；应写“约 0.9× / 约 3.3×”，不写固定常数。
- **归因边界**：未做逐请求 profile；收益由 base→c1→c2→c3→c4 逐级对照及 arch2 各提交定位。c1 一项占旧基线降幅约 **81%**（−201.77 µs / 总 −250.07 µs），c3 次之（约 17%）；c2/c4 为小幅 p50 改善；arch 线（arena V2 节点 20→12 B、边 6→2 B、零分配 domain 集、正则 intern、跨列表暂存灌入、A-fix）再降约 −3.9%（101.50→97.52）并显著降内存/装载。**F 合入后**：full finalize 1,153→921 ms（−232，−20.1%）、total 2,116.5→1,840.5 ms（−13.0%）；bare finalize 1,076→856 ms（−220，−20.4%）、total 2,018→1,749.5 ms（−13.3%）；延迟无回退（p50 67.30→67.50 µs +0.3% 噪声、mean 93.84→92.18；bare p50 持平、mean −1.7%）。
- **计时边界**：官方计时只含 `HandleRequest`（`newBenchRequest` 在计时外）；Rust 为 match-only 预建请求（cache-cold 可能偏悲观）。Rust 不报 rps，吞吐按均值折算，仅作量级参照（短窗官方实测 9,698 / 11,058 req/s）。旧窗单次顺序结果（102.39 / 332.56、3.25×）已由 §3.2 的 R1 独立复验干净窗取代，此处不再作为主结论。

### 3.3 装载与 finalize（同语料）

| 阶段 | 官方（干净窗 R1 / 短窗） | ZEN-RS 旧基线 base | ZEN-RS arch2 / 合并后集成 | F 合入后（静默 ABBA，20:09–20:11；同窗 F-base `766a3bd` 语义） |
|---|---:|---:|---:|---:|
| load | 607.2 ms（旧窗）/ 1,083.7 ms（短窗 r1） | 1,011.2 ms | 953.2 ms / 871–913 ms | full 963.0→**919.5 ms**（−4.5%）；bare 942→**893 ms**（−5.2%） |
| finalize | 77.8 ms / 80.9 ms | 1,676.1 ms | 1,111.8 ms / 1,047–1,075 ms | full 1,153→**921 ms**（−232 / −20.1%）；bare 1,076→**856 ms**（−220 / −20.4%）；**flat-first 独立复验**（F 基线→flat-first，非严格静默窗）：full 933.28→826.38 ms（−106.90 / −11.45%；4/4 对为负）、bare 996.18→868.65 ms（−12.80%；3/4 对负，仅参考） |
| 合计 | 684.9 ms / 1,164.6 ms（短窗 r2 699.8 ms；官方 load 抖动 625–1,084） | **2,687 ms**（抖动 2,396–2,687） | **2,065 ms** / **1,918–1,988 ms**（两轮均值 1,953） | full 2,116.5→**1,840.5 ms**（−276 / −13.0%；单跑 1,755–1,926）；bare 2,018→**1,749.5 ms**（−268.5 / −13.3%）；**flat-first 独立**：同窗 full total 1,870.13→1,749.40 ms（−6.46%），与 F 静默窗 1,840.5 不同窗、不混算；独立基准复核（ABBA 终稿）usable full finalize 956.86→853.33 ms（−10.82%）、total 1,878.75→1,830.18 ms（−2.59%，strict-alone −11.61% / −6.57%）；bare finalize −10.80% |

- 独立复验另两次记录：counter 运行 base 2,579→arch 2,406 ms（−6.7%）；arch 门禁 2,396→2,222 ms（−7%）；优化器窗 base 2,396 ms。方向一致：**arch 主要压 finalize（1,538–1,676→1,112 ms，约 −30%）**，load 基本持平（约 950–1,013 ms）；总降幅 7–23% 因 base 抖动不稳。
- **F 合入后 ABBA**：20:09–20:11 静默窗（`cargo_procs=0`，8 次运行 wall 9.9–15.2s）；full/bare 各 2 轮/臂（base→new→new→base）；独立复验与实施报告逐值一致；17:16 原型轮已降级不作证据（D4）。**F 已合入**（`opt/arch-f@880eb55`，merge `8f6e8c2`；finalize −232/−220 ms、total −13.0%/−13.3%；8/8 verdict/TSV 哈希同基线；`zen-rules` 346/0/15 含 `lazy_tree_prune` 3）；**E1 未合**、**1b-B 待评估**。
- **目标 ≤1,800 ms 未达**（arch2 2,065；合并后 1,918–1,988；F 合入后均值 1,840.5、单跑 1,755–1,926，未稳健 ≤1,800）；**flat-first 后 ≤1,800 ms 仍未稳达**（flat-first 单窗 total 1,749.40，但同窗 base 1,870.13；独立基准复核 usable new 均值 1,830.18、strict-alone 1,755.30（n=2），均值口径差异须保留）。finalize 仍约为官方 14×（921 vs 80.9 ms；阶段口径不同，仅量级参考），子阶段未拆。
- **T1 组合树独立基准（bench-independent；10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）**：full_x finalize 950.40→854.30 ms（−96.10 ms，−10.11%）、total 1,894.16→1,796.31 ms（−83.75 ms，−5.17%）、load −0.19%、延迟均值 93.01→82.43 µs（−11.38%）、p50 68.20→58.75 µs；33k cookie 四形状 finalize −9.49%～−16.36%、total −5.49%～−11.56%，res_hit −74.41%、res_miss −66.43%；5k 四形状 true_miss −66.00%、hit −60.47%、res_hit −79.40%、res_miss −72.45%，finalize −11.29%～−12.62%、total −3.33%～−9.15%；bare_x finalize −11.56%、total −0.55%（base n=1、load +11.76% 噪声主导，仅参考）；**≤1,800 ms 仍未稳达**；不得与 F/FF/bench_next 跨窗相加相减。

### 3.4 `$cookie` 精确名索引（独立复验）

- **独立 S4 复验（候选分支；OFF→ON→ON→OFF，rounds=1，load 14–63%，非严格静默窗；非 T1 组合树）**：33k：`full_cookie_true_miss` 231.70→89.28 µs（−61.5%）、`full_cookie_hit` 207.36→97.16 µs（−53.1%）、`res_cookie_hit` 291.79→107.98 µs（−63.0%；稳态 80.16，一次 63% 负载尖峰 135.81）、`full_nosite` 78.95→63.52 µs（−19.5%）、`bare` 41.67→38.59 µs（−7.4%，p95 +3.3% 噪声级）；5k：`full_cookie_true_miss` 243.38→75.91 µs（−68.8%）、`full_cookie_hit` 195.94→75.16 µs（−61.6%）、`res_cookie_hit` 303.22→64.14 µs（−78.8%）、`full_nosite` 62.30→56.34 µs（−9.6%）、`bare` 34.44→29.05 µs（−15.6%）。12/12 决策哈希/applied 一致；21/21 案 ON/OFF 对拍；74/74 探针（含 4096/4097 阈值回退、`ZEN_COOKIE_INDEX=0`、removeparam/generic/exception/badfilter/domain 混合分类、多 action 键语义）。
- **独立基准复核（ABBA 终稿；33k 6 形状、5k 4 形状；每臂 n=1–2）**：33k `full_cookie_true_miss` −57.2%、`full_cookie_hit` −55.6%、`res_cookie_hit` −75.8%（OFF n=1）、`bare` −24.1%、`full_x` −19.6%、`res_cookie_miss` −65.3%；5k `full_cookie_true_miss` −64.1%、`full_cookie_hit` −61.4%、`res_cookie_hit` −80.3%、`res_cookie_miss` −73.2%（样本量小，仅作辅助）；8 形状 ON/OFF TSV 逐字节一致、verdict/detail/applied 一致。方向与量级与独立 S4 一致。
- **T1 组合树独立基准（bench-independent，未读 S4；10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）**：33k `full_cookie_true_miss` 230.38→94.40 µs（−59.02%）、`full_cookie_hit` 201.16→97.61（−51.48%）、`res_cookie_hit` 309.70→79.26（−74.41%，base n=1）、`res_cookie_miss` 179.45→60.23（−66.43%）；5k `full_cookie_true_miss` 229.54→78.04（−66.00%）、`full_cookie_hit` 199.12→78.72（−60.47%）、`res_cookie_hit` 311.00→64.07（−79.40%）、`res_cookie_miss` 174.80→48.16（−72.45%）；10 形状全部有 strict 配对（37 行；35 槽位两臂 n=2、3 形状 base n=1=33k_res_cookie_hit/5k_full_cookie_hit/33k_bare_x）；finalize/total 同步下降（33k cookie finalize −9.49%～−16.36%、total −5.49%～−11.56%；5k finalize −11.29%～−12.62%、total −3.33%～−9.15%）；10 形状 37 行 rc=0、verdict/detail/counts 两臂全同，TSV 可比的 full_x sha `2e488c49…`、bare_x sha `b5ef7319…` 两臂相同（仅旁证，不替代 21 案 parity）。
- **口径**：独立 S4 在候选分支上测得；独立基准为 T1 组合树（flat-first + 精确名索引，未含派生前缀分支）对 d610294 的 strict 行实测，单机 1 quad、35 槽位两臂 n=2、3 形状 base n=1、非统计显著，与 F/FF/bench_next 窗口/口径不同、不得跨窗相加相减；T1 为仅取精确名索引、不含 `$cookie` 目标域联动的适配版；无真实浏览器流量；响应为构造 Set-Cookie 形状；flat/基准中的 `bare` 为 `bare_x`（cross-site + latency limit）口径。

---

## 4. 内存与判定一致性

### 4.1 引擎内存（同语料同机；独立复验；arch2/A+C1+C2+B 与合并后集成同值）

| 指标 | 旧基线 `e445f3e` | 集成分支（arch2；F 合入后另列） | 目标/判读 |
|---|---|---|---|
| live heap（33k full_x） | 232.56 MB（221.8 MiB） | arch2 **210.50 MB（200.7 MiB）**；**F 合入后 211.0 MB（201.3 MiB，211,023,791 B）**（+0.5 MB） | arch2 **−9.48%**；F 后 **−9.27%** |
| 每规则活堆（live / stored_total） | 268.93 B | arch2 **243.42 B**；**F 后 244.02 B**（+0.6 B） | **≤220 B 未达**（差 24.0 B） |
| 整进程 WS（3 轮后） | 287.3–289.5 MB | 256.5–257.9 MB（arch2；短窗 256.7–261.9 MB；F 独立窗相对同窗 base −10.3%，本机 F 单轮 battery full_x/bare_x 256.9–258.4 MB） | **−10.1%～−10.7%**；短窗/F 窗抖动随窗口 |
| flat-first（独立复验，F 基线→flat-first） | — | live 201.25→200.72 MiB（−0.53 MiB，−0.26%）；每规则 244.03→243.38 B（−0.65 B）；WS 256.52→255.14 MiB（−0.54%，噪声级）；峰值 WS/私有 −1.2%/−0.94%（噪声） | ≤220 B 仍未达（差约 23.4 B）；T1 组合树独立基准（10 形状、37 strict 行；35 槽位两臂 n=2、3 形状 base n=1）：live_heap −0.25%～−0.26%（−0.51~−0.53 MiB）、bytes/rule 244.03→243.41（−0.62 B，各形状 243.39–243.42）、peak_wset −0.19%～−1.28%、peak_pagefile −0.37%～−1.32%（无增长）；private_ws 混合（−6.49%～+3.11%，噪声） |
| 私有提交（3 轮后） | 297.8–312.2 MB | 257.8–270.3 MB（arch2；F 独立窗相对同窗 base −12.9%） | 同方向下降；抖动随窗口 |
| bare live / 每规则 | 232.56 MB / 268.9 B | F 合入后 211.0 MB / 244.0 B（arch2 210.50 MB / 243.4 B） | 与 full_x 同 |
| eager 回放（3×33k full 后，arch 探针） | — | 219.2 MB / **265.8 B/规则** | 探针参考值，未独立重跑；仍 >220 B |
| L 探针（lazy） | — | 204.1 MB / 247.4 B | 未落地 |
| F 内存代价（vs arch2） | — | **+521,572 B（+0.497 MiB；+0.6 B/规则）＝死结构 427,721 B（82.0%）＋叶池 slack 98,264 B（18.8%）− 残差 4,413 B**；谓词盒 freeze 后已释放；无规则对象保留 | lazy freeze 剪枝的设计代价；`shrink_to_fit`/压缩未做 |
| 官方 v0.31.2（867,567 条） | 装载后 WS 264.9–270.4 MiB / 私有 299.4–305.2；3 轮后 WS **408.3–410.1 MiB** / 私有 441.6–443.5 MiB（独立复验 R1 窗；合并后短窗 clean_ab 实测 WS 404.9–407.1 / 私有 441.9–444.7 MiB）；Go `heap_alloc` 稳定 167.5 MiB | 同左 | 官方 3 轮后上升来自 Go GC 堆目标扩张，非存活对象增长；两侧口径/进程模型不同，不能简单说谁更省 |

**怎么读**：arch2 把 live heap 降 **9.48%**、每规则降至 **243.42 B**、WS 降约 **10%**；F 合入后 live +0.5 MB（**211.0 MB，−9.27%**）、每规则 **244.02 B**（+0.6 B），**仍未达 ≤220 B 目标**（eager 回放 265.8 B 更高）；F 的 +0.5 MB 来自冻结保留的死结构（427,721 B）+ 叶池 slack（98,264 B），谓词盒已释放、无规则对象保留；**flat-first 已并入 T1；E1 未合、1b-B 待评估、L/D1/E 未落地**。**flat-first 独立复验**：live heap 201.25→200.72 MiB（−0.53 MiB）、每规则 244.03→243.38 B（−0.65 B；≤220 B 仍未达，差约 23.4 B）、WS 256.52→255.14 MiB（−0.54%，噪声级）、峰值 WS/私有 −1.2%/−0.94%（噪声）；**`$cookie` 精确名索引内存影响仅实施方自测**（索引约 25–35 KB 估算，RSS/私有提交 +0.0–0.5 MB 噪声内；**未独立测量**）；T1 组合树独立基准实测（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）：live_heap −0.25%～−0.26%（−0.51~−0.53 MiB）、每规则 244.03→243.41 B（−0.62 B，各形状 243.39–243.42；≤220 B 未达，差约 23.4 B）、peak_wset/peak_pagefile 无增长（−0.19%～−1.28% / −0.37%～−1.32%）、private_ws 混合（−6.49%～+3.11%，噪声）；`$cookie` 索引增量低于分辨率未单独分离。官方 3 轮后 WS/私有仍高于 Rust（约 59%/70%），但 `heap_alloc` 稳定，增长来自 GC 策略而非规则数据量；Go `heap_alloc` 与 Rust `live_heap` 口径不同、采样时刻不同，**不能简单说“Rust 更省”或据此判泄漏**。

### 4.2 拦截判定一致性（cross-site 同条件）

- **blocked**：官方 5,559，Rust 5,560；交集 **5,559**，官方独有 **0**，Rust 独有 **1**（`https://translate.googleapis.com/element/log?...`）。差 1 条（0.003%）。
- **改写/重定向**：官方 R 899，Rust redirect 901；交集 **899**，官方独有 **0**，Rust 独有 **2**（`https://ssl.p.jwpcdn.com/player/v/8.25.8/googima.js`、`…/8.38.5/googima.js`）。差 2 条（0.006%）。
- **口径说明**：官方 `R` = `HandleRequest` 返回 `resp==nil` 且 URL 被改；Rust `redirected` = 产生 URL 改写/重定向动作（harness `url_changed` 另含 blocked 行回显原 URL，不用于此比较）。cross-site 下两者已高度对齐。
- **残留 3 条**：与 `parse_errors=2,389` 的关系未做规则级 trace；同形后决策已基本一致，说明 `parse_errors` 对这组 URL 的阻断/改写结果影响 ≤3 条（或 0），但因果未证。
- **已作废的旧结论**：裸 GET 下官方独有 15 / Rust 独有 4、官方 R 899 vs Rust 319（632 条 YouTube 改写差）是探针缺 Script/3p 头产生的伪差异（Rust 侧 `$script`/`$third-party` 不成立），不再作为语义差距结论；同形后官方项全部被 Rust 覆盖。
- **合并后及 F 合入后对拍（9 档 33k/5k，集成分支 `integration/verified-20261216` 1 轮）**：9 个形状的 TSV 与 base/arch2 **SHA-256 全同**（33k_full_x `2e488c49…`、bare `210c8583…`、bare_x `b5ef7319…`、5k 6 形 `b153956b…`/`389b7cbd…`/`b93675c1…`/`a59fa059…`）；full_x verdict `dba1a8aa…` / detail `4f8fad0a…`、blocked 5,560、redirected 901、applied 7,430 不变；rules 864,775（853,008 + 11,767）、parse_errors 2,389、dedup 101,198、badfilter 45 不变。合并及 F 合入均未改变语义（F 合入后复跑 9 档对拍日志与 TSV 见内部交付包，不随公开仓库发布）。flat-first 独立复验 33k full/bare（各 2 quad × 4）TSV 逐字节同 F 基线（full_x `2e488c49…`、bare_x `b5ef7319…`，8/8 次同；blocked 5,560/redirected 901/applied 7,430；5,548/319/6,484），决策哈希/计数与 F 一致；`$cookie` 精确名索引独立 S4 21/21 案 ON/OFF 逐字节一致、12/12 新增 cookie 形状 applied/期望全中、74/74 探针通过；独立基准复核 8 形状 ON/OFF TSV 逐字节一致；T1（flat-first + `$cookie` 精确名索引；不含 `$cookie` 目标域联动）组合树 9 档/21 案独立对拍已通过（9/9 与 F 基线逐字节相同、21/21 ON/OFF 逐字节一致、PARITY_EXIT=0）；T1 组合树独立 delta 复验 PASS-WITH-RISK；独立基准实测（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）：full_x finalize −10.11%/total −5.17%、latency −11.38%、live_heap −0.25%～−0.26%；≤1,800 ms/≤220 B 仍未达。

### 4.3 规则计数对账（未完成项）

- 官方 accepted 1,048,618（1,040,051 规则 + 8,567 例外），stored 867,567（859,000 + 8,567），accepted_not_stored 181,051（官方未细分类）。
- Rust：parsed_total 966,418（953,739 + 12,679）；cosmetic 89,789；parse_errors 2,389；badfilter 45；dedup 101,198；stored_before_finalize 877,103；finalize 移除 12,328；stored 864,775（853,008 + 11,767）。
- 净差 2,792 = primary +5,992（官方多）+ exceptions −3,200（Rust 多）。**未做逐规则指纹对账**；`parse_errors=2,389` 定义=解析器/注入器 Err 行累计（占原始行 0.219%），官方无同类暴露数，对决策差贡献未隔离。

---

## 5. 稳定性与资源行为

**能下的结论**：

- **引擎**：99,909 次匹配两侧均 0 errors、无崩溃、无超时；3 轮决策哈希一致（官方 `3a488b52…` 为 cross-site r3 决策哈希；Rust verdict hash `dba1a8aa…`，两套哈希不可互比）。
- **90s 代理 soak（8 并发、同 5,486 条全阻断 HTTP URL）**：官方 219,440 请求 / 96.23 s，全部 HTTP 403（拦截页），0 errors；Rust 307,216 请求 / 95.51 s，全部 HTTP 204（空响应），0 errors；两侧无崩溃、自行退出（`forced=false`）、端口释放；首批流量后工作集进入平台（官方中位 399.1 / 末值 399.3 MiB，Rust 312.6 / 312.7 MiB），剩余约 85 s 漂移 <0.5%。
  - 边界：官方是 Go harness（引擎+HTTP 代理）返回 403 带正文，Rust 是 `--headless` 返回 204 空体；**响应形态不同，不是同条件吞吐对照**；批级 p50 官方 2,440 µs vs Rust 1,621 µs 仅方向性；90s 太短，**不能判泄漏**；OLS 斜率因首批阶跃低 R² 无意义；不代表转发/改写路径稳定性。
- **完整 GUI 未运行**：官方 `-start` 会向 CurrentUser Root 装 CA、写 HKCU 系统代理，CLI 无 headless/数据目录开关；两侧 soak 均非 GUI（无 WebView2 子进程）。**没有同条件 GUI 应用级长稳/内存对照**。
- **Rust 历史（非同条件对照）**：3,144 条规则沙箱 2h 双臂净 +0.0783 MB/h（`LEAK=PLATEAU`）；872,968 条合成规则 2h 私有提交 +6.21 MB/h，未达 ≤1 MB/h、根因未定位；真实浏览器 12-13 轮 `PASS-WITH-RISK`（对象为冻结 exe，非当前树）；87 万真实配置 24h、HTTPS 解密热态未测；T1 组合树未重跑 soak/真实浏览器/八项验收。
- **健壮性源码差**：Rust zstd 未设 8 MiB 窗口上限（官方 #882 已设）、zstd/brotli 解码器每响应新建（官方 #919 已池化）仍待跟进；非 UTF-8 页面不改写已由集成分支补齐（官方 #863），见 §6.3。

---

## 6. 官方演进 vs ZEN-RS 现有优化

### 6.1 官方 v0.25.1 → v0.31.2 的优化主线（源码级）

官方 99 个提交、323 文件、+27,758/−3,627；`*.go` 170→224 文件、21,525→42,144 行。与性能/内存/稳定性直接相关的：

- 跨列表去重（#804）；修饰符外置+共享（#816/#821，Rule 128→32 B）；`||domain^` 域索引（#835）；树节点 96→64 B 与前缀共享（#836/#849）；TLD 倒序 host trie（#810）；无 `#` 行早拒（#828）；移除每请求拷贝与 response 侧 action 前置闸门（#851）；removeparam 预筛（#887）；Referer/公共后缀每请求只解析一次（#871）。
- zstd 8 MiB 窗口上限 + 解码器池化（#882/#919）；出站连接池 copy buffer（#880）；证书缓存泄漏修复（#918）；WebSocket 101 随包字节（#884）；原编码响应改写（#863）。
- 功能大项：DoH + CNAME 链阻断（10 个提交）、脚本库、hwkey/TPM、i18n 与第 12 种语言；master 另有 Service Worker 页面注入（#937）、隧道/WS 半关闭（#927）、Linux `TCP_USER_TIMEOUT`（#935）、嵌套 walk 去分配（#926）等 11 个提交。

### 6.2 ZEN-RS 已对齐或领先

- 已对齐（集成分支并入后）：#851 response 闸门、#868 `*` 归 generic、#887 removeparam 预筛、#918 证书 LRU 无泄漏、#797 IIFE、#836/#849 的结构目标（Rust arena 节点 20→12 B / 边 6→2 B，官方 64 B）、#863 非 UTF-8 原编码响应改写（GBK/Shift_JIS/UTF-16/`<meta>` 嗅探，`6f774ef`）、`$~all` 取反拒绝（`5610649`）、extendedcss 同步 + IIFE（`9d71436`）、配置迁移 v0.26.1/v0.27.0 + 默认订阅 URL（`d06ae4d`）、导入配置后按需 `--start`（`c188da3`）、更新基线常量 v0.31.2 / 发布页（`16e7ab2`）、跨表去重与重复工作消除（H1/H2/L1b/L1c/L2a/L3）、F 惰性剪枝（`opt/arch-f` `5792212`+`880eb55`，合入 merge `8f6e8c2`；finalize −20%、内存 +0.5 MB 已披露）、flat-first（扁平装载/树延迟建/flat 扫描与 coverage 单遍；独立复验 finalize −11.45%、每规则 243.38 B）、`$cookie` 精确名反查索引（ZEN_COOKIE_INDEX，4096 条上限，超限回退；独立 S4 21/21 对拍、74/74 探针、12/12 决策一致）。
- 匹配热路径：旧基线 3.25× 差距已消（c1 `$domain` 零分配 + 单遍早退、c2 去掉重复 `matches_url`、c3 候选精确剔除、c4 prefilter 优先、arch2 arena/domain 集/正则 intern/跨表暂存）——见 §3.2。
- 领先/不同：
  - **TLS + HTTP/2 双层指纹镜像**：官方 #819 只镜像 ClientHello（提交正文明确 h2 指纹仍是 Go 的）；Rust 另做 h2 SETTINGS/窗口/伪头/头序（真机帧级对照官方尚未取得，属未验证领先项）。
  - **上游代理**：http/https/socks5/socks5h、**单跳**与 Basic/RFC1929 鉴权；官方 v0.31.2 无此能力；Go 基线同为单跳（不支持多跳链；socks5h 按 socks5 处理，由代理解析域名）。
  - **规则树**：冻结只读无锁 arena，节点 12 B/边 2 B（旧 20 B/6 B），远小于 Go 64 B；并行装载；generic 分桶、removeparam 参数名反查、flat 装载与 `$cookie` 精确名索引；身份键去重与文本 arena。
  - **产品形态**：单进程 egui，无 WebView2/Edge 子进程；不静默装根证书、不静默改系统代理；后台订阅同步不阻塞启动（旧 97–120 s → 1.9 s 就绪）。

### 6.3 ZEN-RS 未优化到位/未跟进（按建议优先级）

| 优先级 | 项 | 状态 | 证据/影响 |
|---|---|---|---|
| ~~P0（旧基线实测）~~ **已优化** | 真实 Script/第三方请求的匹配热路径 | **已关闭**（旧基线 3.25× → 集成分支 ≈0.89–0.91×） | c1 −58.0%、c3 −29.4%、c4 0.950×、arch2 0.913×、合并后短窗 0.886×；bare ≈0.63×；见 §3.2。未做逐请求 profile |
| **P0（未达目标）** | 装载/finalize | **部分改善，目标未达** | base 2,687→arch2 2,065 ms（−23%）→F 合入后 **1,840.5 ms**（均值，单跑 1,755–1,926；finalize 1,153→921）；合并后 1,918–1,988 ms；**目标 ≤1,800 ms 未达**；finalize 921 ms 仍远高于官方 80.9 ms（口径不同）；F 与 flat-first 已并入 T1、E1 未合、1b-B 待评估；flat-first 独立复验 finalize 933.28→826.38 ms（−11.45%）、total 同窗 1,870.13→1,749.40（−6.46%，独立基准复核 usable −10.82%/−2.59%）；T1 组合树独立基准（10 形状、37 strict 行；35 槽位两臂 n=2、3 形状 base n=1）：full_x finalize 950.40→854.30 ms（−10.11%）、total 1,894.16→1,796.31 ms（−5.17%）；≤1,800 ms 仍未稳达 |
| **P1（内存目标）** | 每规则内存 ≤220 B | **未达** | 268.93→arch2 243.42 B→F 244.02 B（+0.6 B）；eager 回放 265.8 B；live 232.56→211.0 MB（−9.27%；arch2 −9.48%）、WS −10.1%～−10.7%；F 已合入（+0.5 MB 死结构/叶 slack）；flat-first 独立复验 live 201.25→200.72 MiB（−0.53 MiB）、每规则 243.38 B（≤220 B 未达，差 ~23.4 B）；`$cookie` 索引内存仅实施方自测（约 25–35 KB/噪声内，未独立）；E1 未合、1b-B 待评估；L/D1/E 未落地 |
| **P1** | `$domain` / `$method` 每检查分配（旧 G1） | **`$domain` 已处理（c1）；`$method` 未单列验证** | c1 `$domain` 借用零 `format!` + 单遍早退；H1/H2 复用 parsed Url、缩减 TTFB 探针 |
| **P1（安全）** | zstd 无 8 MiB 窗口上限（旧 G2） | **未跟进** | 官方 #882；恶意小帧可致大内存放大；正常站点无差异 |
| **P1** | zstd/brotli 解码器不复用（旧 G3） | **未跟进** | 官方 #919；大页面反复解压时分配与 GC；幅度待测 |
| ~~P1（正确性）~~ **已并入** | 非 UTF-8 页面不改写（旧 G4） | **已并入 `6f774ef`**（parity G1） | 官方 #863；GBK/Shift_JIS/UTF-16/`<meta>` 嗅探；`zenplus_charset_test`、`zenplus_charset_real_test` 通过 |
| **P2（未并入）** | 受信脚本并集（G3 `trusted-*`）、链式空闲 180s（G4）、列表下载走上游（G6）、PAC `?v=`（G8）、iframe 文档注入（PO-3）、Service Worker 导航（PO-4） | **暂缓/保持** | `trusted-*` 保持拒绝，待用户明确裁决；链式空闲保持 30s（不升 180s）；列表下载走上游未并入、未闭环；`?v=` 未做；iframe/SW 仅有设计/补丁方案、无真机 e2e |
| **P2（master-only）** | 隧道/WS 半关闭（G7）、Linux `TCP_USER_TIMEOUT`（G8）、嵌套 walk 分配（G9） | 待验证 | 仅官方 master；G7/G9 在 Rust 可能已等价/无此问题，需专项验证后再定 |
| **P2（功能差）** | DoH/CNAME、按应用路由（代理侧未接入）、脚本库覆盖、自更新、hwkey/12 语言、`$jsonprune` AdGuard 方言、`$cookie` 目标域联动、GAC/L/D1/E、H4–H8/L1a（F 已合入；E1 未合、1b-B 待评估） | 未做/未闭环 | 不是速度优化；`$jsonprune` 5 条 YouTube + 10 条社交规则未覆盖；`$cookie` 目标域联动缺失；见对齐审计（不随公开仓库发布） |
| **P3（取舍）** | `||domain^` exact-domain 索引（G5） | 仍未照搬 | 官方 #835；Rust 既有分析净省约 4.8 MB，可能变慢 |
| **P3（取舍）** | 证书叶缓存 128 vs 官方 5800（G15） | 未改 | 内存换握手延迟；需 HTTPS 延迟实测 |
| **未定** | 无 `#` 行早拒等价性（G16）、H4–H8/L1a | 未做/未核对 | 官方 #828；H4–H8、L1a 本轮未做 |

**注意**：旧基线 3.25× 匹配差距已由 c1–c4 + 架构线关闭（单窗相对值）；F 进一步压 finalize（−20%）、flat-first 独立复验再压 finalize（−11.45%）但装载/内存目标仍未达。G1(`$domain`)/G4 已在集成分支处理，G2/G3 仍未跟进；上述“影响”为源码级推断（官方有、Rust 无），**未做单变量 A/B 归因**，不能把剩余差距全部归给任一项。**已并入与未并入的完整清单**见项目交付包内对齐审计/独立复验报告（不随公开仓库发布）。

---

## 7. 历史优化轨迹（2026-12-09 → 12-16，用于判断“哪些已经做过”）

以下来自项目既有文档/实测（历史审计台账，277 条指标）；条件是各轮构建/语料，不是本轮官方对比，**不可与 §3 的官方数字拼接成“总收益”**。

| 项 | 优化前 | 优化后 | 幅度/条件 |
|---|---|---|---|
| 请求均值（Rust 前 vs 后，同语料） | 552.02 µs | **101.57 µs**（p50 74.70、p95 246.40） | 5.44×；3 轮 199,818 样本；12-12 构建，单实施方；属旧请求形状/旧探针 |
| 33k full_x 匹配均值（独立复验干净窗 R1） | 旧基线 347.59 µs（`e445f3e`） | **c4 101.50 / arch2 97.52 µs**；合并后短窗 90.35 µs | c1 −58.0%、c3 −29.4%；c4/official 0.950×、arch2 0.913×、短窗 0.886×；bare ≈0.63×；见 §3.2 |
| 引擎内存（独立复验 + F） | live 232.56 MB / 268.9 B/规则 / WS 289.5 MB | **arch2 live 210.50 MB / 243.42 B/规则 → F 211.0 MB / 244.02 B/规则**；WS −10.1%～−10.7% | −9.27%（arch2 −9.48%）；F +0.5 MB（死结构+叶 slack）；≤220 B 未达（flat-first 独立复验：live 201.25→200.72 MiB、每规则 243.38 B）；eager 回放 265.8 B；`$cookie` 索引内存仅实施方自测（约 25–35 KB/噪声内，未独立）；E1 未合、1b-B 待评估；L/D1/E 未落地 |
| 装载+finalize（独立复验 + F） | base 2,687 ms（抖动 2,396–2,687） | **arch2 2,065 ms；合并后短窗 1,953 ms；F 合入后 1,840.5 ms（单跑 1,755–1,926）** | arch2 −23%（base 抖动）；F total −13.0%/finalize −20.1%（静默 ABBA）；**flat-first 独立复验**：finalize 933.28→826.38 ms（−11.45%）、total 同窗 1,870.13→1,749.40 ms（−6.46%；独立基准复核 usable −10.82%/−2.59%）；T1 组合树独立基准：full_x finalize 950.40→854.30 ms（−10.11%）、total 1,894.16→1,796.31 ms（−5.17%，10 形状/37 strict 行；35 槽位两臂 n=2、3 形状 base n=1）；目标 ≤1,800 ms 未达；F 与 flat-first 已并入 T1、E1 未合、1b-B 待评估 |
| 合并后 / F / flat-first 对拍 | base / arch2 TSV | **合并后、F 合入后 9 档与 flat-first 33k full/bare 对拍均逐字节相同** | 33k/5k；规则 864,775、parse_errors 2,389、dedup 101,198 不变；T1 组合树 9 档/21 案独立对拍已通过（9/9 与 F 基线逐字节同、21/21 ON/OFF 同） |
| 对标 Go fork `873a144`（同语料） | 92.46 µs（均值） | 101.57 µs（Rust） | Rust 均值 1.10×（跨分位/不同 profile） |
| 规则库活堆 | — | **241.07 B/规则** vs Go fork 288.22 B/规则 | Go 高 19.56%；独立复现；仅规则引擎活堆 |
| 整进程私有提交 | 409.86 B/规则（Go fork 对照） | **352.50 B/规则**（Rust） | Rust 低约 14%；同 11 列表 A/B |
| 整进程每规则 WS（跨代趋势） | 约 1.2 KB/规则（12-09 初版 94 万条） | **339.41 B/规则**（12-13，864,775 条） | 约 −65%～−70%；跨代/跨语料，只作趋势 |
| 装载（864,702 条，10 启用列表） | 1,137 ms | **623 ms** | 1.825×；端到端 2,550→1,991 ms（−21.9%） |
| 装载（937,104 条，44 列表） | 3,435 ms | **1,968 ms** | −42.7%；独立复验端到端 −28.6% |
| 启动（真实 12 列表） | 订阅同步阻塞 97–120 s | **1.9 s 就绪** | 后台同步；首轮 7 更新 0 失败 |
| 872,968 规则就绪（合成扩展） | — | **2.42 s** / 建引擎 2.21 s | 非真实 63 列表；185 s 窗 |
| 出站连接池冷→温 | 69.8–115.9 ms | 21.6–70.0 ms | 5 站：−24.8%～−75.4%；单机单出口 |
| 2 小时双臂长稳（3,144 条沙箱） | — | 净 **+0.0783 MB/h** | `LEAK=PLATEAU`；非 87 万条 |
| 87 万级 2 小时（872,968 条） | — | **+6.21 MB/h** | 未达 ≤1 MB/h、根因未定位 |
| 90s 代理 soak（本轮） | — | 官方 219,440 / Rust 307,216 请求，均 0 errors | 见 §5；非 GUI、非泄漏判定 |
| 全量测试 | 1,225 passed / 0 failed / 21 ignored（94 套件，12:59 旧基线） | **F 基线独立实测：1,293 passed / 0 failed / 21 ignored**（103 次 test result／102 个目标；12-16 20:36–20:43；另 real-rules 复跑 209/0/2）；**T1 组合树独立复验实测：1,315 passed / 0 failed / 21 ignored**（106 次 test result／104 个目标；zen-rules 368/0/15） | 5 crates release（=整个 workspace）；T1 新增 flat_first_visibility（8+1 嵌套子进程）、cookie_index_test（11）、cookie.rs 单测 2；T1 组合树全量独立复验已通过（PASS-WITH-RISK，delta 范围）；T1 经 worktree `build.ps1` 运行；另在 T1-only 洁净 target 复跑独立 `-p zen-filter --features real-rules` EXIT 0（22 段、209/0/2；23:51 E0599 系错误 cwd 遗留 target 污染，已关闭）；F 未跑 `build.ps1` 包装；产品 exe 未重建 |
| 单文件 exe | 12.7 MB（12-09 初版） | 20,143,616 B（12-16 13:07 隔离 target 重建，sha256 `ecca08ab…`；集成分支未重建） | `--version`/`--help` 退出码 0；运行中的 11:04 旧实例（`80749917…`）未替换；bench 用的是旧 exe，核心引擎未改 |

---

## 8. 已知问题与差距（与对比结论配套）

- **匹配**：旧基线真实脚本路径 3.25× 差距已由优化线关闭（集成分支 ≈0.89–0.91× 官方；bare ≈0.63×）；绝对 µs 随窗口漂移（官方 99.4–107.5），**未做逐请求 profile/规则级归因**。
- **装载/finalize**：base 2,687→arch2 2,065（−23%，base 抖动 2,396–2,687）→F 合入后 **1,840.5 ms**（静默 ABBA 均值，单跑 1,755–1,926；finalize 1,153→921 ms，−20.1%）；合并后 1,918–1,988 ms；**flat-first 独立复验**：finalize 933.28→826.38 ms（−11.45%）、total 同窗 1,870.13→1,749.40 ms（−6.46%；独立基准复核 usable −10.82%/−2.59%）；**目标 ≤1,800 ms 未达 / flat-first 后仍未稳达**；finalize 921 ms（官方 80.9 ms，口径不同），子阶段未拆；**F 与 flat-first 已并入 T1、E1 未合、1b-B 待评估**；T1 组合树独立基准：full_x finalize 950.40→854.30 ms（−10.11%）、total 1,894.16→1,796.31 ms（−5.17%，10 形状/37 strict 行；35 槽位两臂 n=2、3 形状 base n=1）；≤1,800 ms 仍未稳达。
- **内存**：每规则 arch2 243.42→F 244.02 B，**≤220 B 未达**；live 211.0 MB（arch2 210.50）；eager 回放 265.8 B；F 已合入（+0.5 MB 死结构/叶 slack）；**flat-first 独立复验**：live 201.25→200.72 MiB（−0.53 MiB）、每规则 243.38 B（≤220 B 未达，差 ~23.4 B）、WS 变化噪声级；`$cookie` 索引内存仅实施方自测（约 25–35 KB 估算/噪声内，**未独立测量**）；E1 未合、1b-B 待评估；L/D1/E 未落地。
- **对齐缺口（未并入）**：受信脚本并集（`trusted-*` 保持拒绝，待用户裁定）、链式空闲 30s（不升 180s）、列表下载走上游（G6 未并入）、PAC `?v=`（G8 仅部分）、iframe/SW（PO-3/PO-4 暂缓）、`$jsonprune` AdGuard 方言、`$cookie` 目标域联动、DoH/CNAME、按应用路由、脚本库覆盖、自更新、hwkey、更多语言、E1/1b-B、H4–H8/L1a、GAC/L/D1/E；`$~all` 拒绝、非 UTF-8 改写、extendedcss、迁移/默认 URL、更新常量、`--start`、dup H1/H2/L1b/L1c/L2a/L3、F 与 flat-first、`$cookie` 精确名索引（ZEN_COOKIE_INDEX，4096 上限，超限回退）已并入 T1；`$cookie` 目标域联动仍在缺口清单。
- **应用级对比缺失**：官方完整 GUI 未运行（CA/系统代理副作用）；90s soak 为 harness/headless 全阻断路径，非 GUI；Rust 应用级 12-13 轮 `PASS-WITH-RISK`（冻结 exe，非当前树），12-16 集成分支未重跑真实浏览器整轮、八项验收、soak 与产品 exe 构建；T1 组合树未重跑真实浏览器/八项验收/soak/产品 exe 构建。
- **87 万真实配置**：24 h 稳态未测；872,968 合成 2 h 有 +6.21 MB/h 未决；HTTPS 热态未测（子进程读不到 CurrentUser 根库，`os error 5`）。
- **判定残留**：1 blocked + 2 redirect 未做规则级 trace；`parse_errors=2,389` 与残留关系未证；规则计数 2,792 差未逐规则对账。
- **测量边界**：full_x 主对比取 R1 正向干净窗（反向轮受编译风暴污染作废），bare 取 R2 clean 段（正/反两轮），full_x 双向 ABBA 仅合并后短窗 2 轮；R1 正向顺序对后跑者不利；绝对 µs 窗口漂移约 ±5–8%；短窗复测 2 轮仅 official/arch2/集成；Rust 预建请求 cache-cold；未跑 N 导航同形；官方 load/finalize 来自其 harness 自报，口径不同；F 合入后 ABBA 仅 2 轮/臂（静默窗 20:09–20:11，仅装载/finalize/内存；未重跑匹配延迟 ABBA）；E1 未合、1b-B 待评估。T1 增补：flat-first 独立复验非严格静默窗（与其它基准并发）；`$cookie` 独立 S4 ABBA rounds=1、load 14–63%（候选分支，非 T1 组合树）；独立基准复核（ABBA 终稿）分 usable / strict-alone 口径，部分形状每臂 n=1–2；T1 组合树独立 delta 复验 PASS-WITH-RISK（对拍通过）；独立基准（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）实测 full_x finalize −10.11%/total −5.17%、latency −11.38%、live_heap −0.25%～−0.26%，33k res_miss −66.43%、5k true_miss −66.00%/res_hit −79.40%；3 形状 base n=1（33k_res_cookie_hit、5k_full_cookie_hit、33k_bare_x）；不跨窗与 bench_next/FF 相加相减；无真实浏览器/长稳/Go 同装置。

---

## 9. 可直接引用的结论（T1/F 历史口径；v0.3.0 请用 §0）

> **以下为 2026-12-16 T1/F 历史口径，不是 v0.3.0 数字**；v0.3.0 可直接引用的结论见 §0。每句带限定，建议原样使用；不要删掉“同语料/单机/官方 v0.31.2/同请求头”。

1. **速度**：在同 33,303 URL、11 文件语料（52.4 MB）、同为 Script 子资源且第三方语义对齐（`Sec-Fetch-Site: cross-site`）的 99,909 次样本上，独立复验干净窗测到：官方 Zen v0.31.2 引擎均值 **106.85 µs**（99.4–107.5）、旧基线 ZEN-RS **347.59 µs（约 3.25×）**；并入引擎优化线 c1–c4 与架构 A/C1/C2/B 后，**c4 101.50 µs（0.950×）、arch2 97.52 µs（0.913×）**，合并后短窗 **90.35 µs vs 官方 101.98 µs（约 0.89×）**；bare 空条件 **56.02 µs vs 官方 89.07 µs（约 0.63×）**。数字是单窗测量、随负载漂移（官方 99.4–107.5），**应写“约 0.9×”，不要当稳定常数**；旧窗 102.39 / 332.56 µs 已由 ABBA 复验取代。
2. **装载**：同语料下旧基线装载+finalize **2,687 ms**（抖动 2,396–2,687），arch2 **2,065 ms**（合并后短窗 1,953 ms），F 合入后 **1,840.5 ms**（静默 ABBA 均值，单跑 1,755–1,926；finalize −20.1%），官方 **684.9 ms**（旧窗）/ 1,164.6 ms（短窗，load 抖动 625–1,084）；目标 ≤1,800 ms 未达；**flat-first 独立复验**再降 finalize 933.28→826.38 ms（−11.45%）、total 同窗 1,870.13→1,749.40 ms（−6.46%；独立基准复核 usable −10.82% / −2.59%，strict-alone −11.61% / −6.57%）、每规则 243.38 B；**≤1,800 ms 仍未稳达**；F 与 flat-first 已并入 T1、E1 未合、1b-B 待评估；T1 组合树独立基准（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1）：full_x finalize 950.40→854.30 ms（−10.11%）、total 1,894.16→1,796.31 ms（−5.17%）、load −0.19%、延迟均值 93.01→82.43 µs（−11.38%）、live_heap −0.25%～−0.26%；33k res_hit −74.41%、res_miss −66.43%，5k true_miss −66.00%、res_hit −79.40%，bare_x finalize −11.56%；不跨窗相加相减；阶段口径不同，按量级参考。
3. **内存**：旧基线 live heap 232.56 MB → arch2 **210.50 MB（−9.48%）** → F 合入后 **211.0 MB（−9.27%；+0.5 MB 死结构/叶 slack）**、每规则 268.93→arch2 243.42→**244.02 B**、WS −10.1%～−10.7%；**目标 ≤220 B/规则未达**（eager 回放 265.8 B；**flat-first 独立复验 live 201.25→200.72 MiB、每规则 243.38 B，≤220 B 未达**；`$cookie` 索引内存仅实施方自测约 25–35 KB/噪声内、未独立；E1 未合、1b-B 待评估；L/D1/E 未落地）。官方 3 轮后 WS 408.3–410.1 MiB / 私有 441.6–443.5 MiB（`heap_alloc` 稳定 167.5 MiB，增长是 Go GC 堆目标扩张）；口径/进程模型不同，不能简单说谁更省。
4. **判定一致性**：同请求头下 blocked 差 **1 条**（官方 5,559 / Rust 5,560，Rust 多拦 `translate.googleapis.com/element/log`）；改写/重定向差 **2 条**（官方 899 / Rust 901，Rust 多改 `jwpcdn` 的 `googima.js`×2）；官方项全部覆盖。合并后及 F 合入后 9 档 33k/5k TSV 与 base/arch2 逐字节相同（SHA-256 全同）；flat-first 独立复验 33k full/bare TSV 与 F 基线逐字节相同；`$cookie` 精确名索引独立 S4 21/21 案 ON/OFF 逐字节一致、12/12 决策一致、74/74 探针；T1 组合树 9 档/21 案独立对拍已通过（9/9 与 F 基线逐字节相同、21/21 ON/OFF 同）。
5. **稳定性**：引擎 99,909 次匹配两侧 0 errors；90s 代理 soak 官方 219,440 请求（403 拦截页）、Rust 307,216 请求（204 空响应）均 0 errors、无崩溃、干净退出；**响应形态/进程模型不同，不是吞吐优劣对照，90s 不判泄漏；官方完整 GUI 未运行**（soak 为 12-16 旧基线轮，集成分支未重跑）。Rust 历史 3,144 条沙箱 2h 净 +0.078 MB/h（平台），872,968 条 2h +6.21 MB/h 未达判据；真实浏览器 12-13 轮 `PASS-WITH-RISK`（冻结 exe）。
6. **源码/对齐**：已并入非 UTF-8 改写、`$~all` 拒绝、extendedcss、迁移/默认 URL、更新常量、`--start`、dup H1/H2/L1b/L1c/L2a/L3 与引擎 c1–c4 + 架构线 + F `opt/arch-f@880eb55` + flat-first + `$cookie` 精确名索引（ZEN_COOKIE_INDEX，4096 上限，超限回退）；**flat-first 已并入 T1（T1 组合树独立 delta 复验 PASS-WITH-RISK；独立基准实测 full_x finalize −10.11%/total −5.17%、latency −11.38%、live_heap −0.25%～−0.26%，10 形状、37 strict 行；35 槽位两臂 n=2、3 形状 base n=1）；E1 未合、1b-B 待评估**；**未并入**：受信脚本并集（`trusted-*` 保持拒绝，待用户裁定）、链式空闲 30s（不升 180s）、列表下载走上游（G6）、PAC `?v=`（G8 部分）、iframe/SW（PO-3/PO-4 暂缓）；zstd 8 MiB 窗口（旧 G2）、解码器复用（旧 G3）未跟进；DoH/CNAME、按应用路由、脚本库、自更新、hwkey、`$jsonprune`、`$cookie` 目标域联动等缺口仍在。Rust 领先在 TLS+HTTP2 双层指纹镜像、单跳上游代理、冻结无锁规则树、generic 分桶/removeparam 反查、flat 装载与 `$cookie` 精确名索引、单进程无 WebView2。
7. **下一步最值得做**：装载/finalize 与内存距目标仍差（≤1,800 ms、≤220 B/规则；F 与 flat-first 已并入 T1，flat-first 再压 finalize −11.45%、每规则 243.38 B）；T1 组合树独立 delta 复验 PASS-WITH-RISK（对拍通过；独立基准 full_x finalize −10.11%/total −5.17%、latency −11.38%、live_heap −0.25%～−0.26%，10 形状、37 strict 行；35 槽位两臂 n=2、3 形状 base n=1；≤1,800 ms/≤220 B 仍未达）；E1 未合、1b-B 待评估，L/D1/E 未落地；按产品需要补对齐缺口（trusted 脚本并集待用户裁决；iframe/SW、列表下载走上游、`$jsonprune`/`$cookie`、DoH/CNAME 等）；zstd 窗口/解码器复用；G6–G9 先验证再移植。

---

## 10. 复现与证据

- 官方源码：`irbis-sh/zen-desktop` v0.31.2 `16cbee0`；官方发布 zip sha256 `22e9b302…`；bench 内嵌 harness `zenbench.exe` sha256 `e3aa8acc…`、cross-site 重建版 `b72348fb…`（仅探针加 `Sec-Fetch-Site`，官方源码逻辑未改）。
- Rust 侧：集成分支 `integration/verified-20261216`（F `opt/arch-f@880eb55` 合入后 = merge `8f6e8c2`；主对比数值为 arch2/合并后窗，F 仅另测装载/finalize 与内存）；T1 集成分支 `integration/next-20261217`（T1 代码 `cae7606`，文档另行提交；flat-first + `$cookie` 精确名索引，不含 `$cookie` 目标域联动；T1 组合树独立 delta 复验 PASS-WITH-RISK（对拍通过）；独立基准已实测（10 形状、37 strict 行、1 quad、单机；35 槽位两臂 n=2、3 形状 base n=1：full_x finalize −10.11%/total −5.17%、latency −11.38%、live_heap −0.25%～−0.26%））；diag harness 自 `crates/zen-filter/examples/parity_engine.rs` 复制（S-only + 同头 + match-only）；各臂独立构建；场景 A/B 与 match-only 差异见 §3.2。
- 本轮原始数据（独立复验干净窗/ABBA 日志、合并后短窗复测、9 档 TSV 对拍与 SHA-256、soak CSV、系统快照 before/after、差异集合与归因提示）保存在项目交付包，不随公开仓库发布。
- 源码审计：官方 v0.31.2 / master `cda33d2` / fork `873a144` 与 Rust 集成分支的逐文件核对（G1–G16、PO/OF/G 对齐审计与行号证据）；内部审计/复验文档不随公开仓库发布。F 最终候选证据（独立终审、实施报告）与 T1 独立复验/独立基准核验证据均为内部交付包，不随公开仓库发布。
- 历史数字：项目 `docs/` 中 12-09～12-16 的性能/内存/长稳报告与历史审计台账；本轮不重复其原始日志，只引用已核对的条目与限定。
- 复现最短路径：同语料同 URL；官方 `zenbench engine -corpus <corpus> -urls <urls> -repeat 3`（`BENCH_PROFILE=full|bare`）；Rust 同头 S-only match-only 3 轮（`DIAG_PROFILE=full|bare`、`ZEN_PARITY_FETCH_SITE=cross-site`、`ZEN_PARITY_LATENCY_LIMIT=33303`）；ABBA 正反交替至少 2 轮，并同窗测官方；不以单次数字或跨窗绝对值下结论。
- **v0.3.0 证据（2026-12-17）**：夜间 6 项 `final\night_integration_20261217\INTEGRATION_REPORT.md` / `INTEGRATION_S4_VERDICT.md`（PASS-WITH-RISK / 0 blocker）；32B `final\mem_round3_20261217\32B_FINAL_VERIFY.md`、`final\mem_verify_20261217\S4_32B_VERIFY.md`；官方同窗 `final\official_compare_20261217\OFFICIAL_COMPARE_20261217.md`（01:11–01:12）；发布事实 `final\release_v0.3.0\RELEASE_v0.3.0_REPORT.md`、`final\omission_audit_20261217\RELEASE_DOC_OMISSION_AUDIT.md`；待裁决台账 `docs/PENDING_DECISIONS.md`。这些内部报告/交付包不随公开仓库发布。
