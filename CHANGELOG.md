# status=active | date=2026-12-17 | verified_at=2026-12-17 01:05 | depends=Cargo.toml#sha256:5f9ebfa6da38a4a1 | supersedes= | scope=ZEN-RS 版本更新日志（v0.2.0 起；发布流程见 docs/RELEASE_PROCESS.md）

# 更新日志（CHANGELOG）

本文件记录 ZEN-RS 的版本更新。版本号三处一致：`Cargo.toml`（`[workspace.package] version`）↔ git tag `vX.Y.Z` ↔ GitHub Release tag；**每次发布 GitHub 必须同时上传该版本最新成品 exe 与 `SHA256SUMS.txt`**，具体步骤见 [`docs/RELEASE_PROCESS.md`](docs/RELEASE_PROCESS.md)。实测数字与口径详见 [`README.md`](README.md) 与 [`docs/COMPARISON_OFFICIAL.md`](docs/COMPARISON_OFFICIAL.md)。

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
- **自更新未接入**：应用内检查 / 下载 / 替换更新尚未实现（`update.manifestUrl` 无 UI 入口）；升级请手动下载 Releases 资产替换 exe。
- 构建机为单台 Windows x64；未做其它平台构建。

### 升级与回退

- 升级：在 [Releases](https://github.com/wlfzsd/ZEN-RS/releases) 下载 `zen-plus-rs-v0.2.0-windows-x64.exe`（用 `SHA256SUMS.txt` 校验）→ 退出正在运行的 ZEN-RS → 用新 exe 替换旧文件（保留旧 exe 备份）→ 启动。
- 回退：退出新实例，重新打开旧 exe（旧 exe 保留即可）；配置 / 数据目录 `%AppData%\Zen`、`%LocalAppData%\Zen` 与 Go 版 / 旧版兼容。
