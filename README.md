<div align="center">

# ZEN-RS

**中文** | [English](#english)

</div>

---

## 中文

# ZEN-RS：比官方最新版更快、进程占用低约四成、把“原包”还给流量的 Zen

**ZEN-RS 是 [Zen](https://github.com/irbis-sh/zen-desktop) 的 Rust 重写增强版**：单进程原生桌面应用（egui，不依赖 WebView2 / Edge），把过滤引擎、系统代理、HTTPS 中间人、HTTP/2 与桌面界面整套移植到 Rust。

同一台机器、同一份 13 个过滤列表（864,775 条规则）、同一批 **33,303 条真实 URL**、同一组请求头，与**官方最新发布 Zen Desktop v0.31.2**（`16cbee0`）做**同窗口 ABBA 实测**：

- **请求处理更快**：匹配均值 **82.53 µs**，官方 **103.83 µs**——均值低 **20.5%**（0.795×），吞吐约 **1.26×**；p95 226.85 µs vs 315.9 µs（低 28.2%）。
- **整进程占用低约四成**：工作集 **254.2 MiB** vs 官方 **406.2 MiB**（低 **37.4%**）；私有提交 **257.6 MiB** vs **443.3 MiB**（低 **41.9%**）。
- **规则数据本身并不更小（如实写）**：Rust 规则活堆 210.49 MB（T1 口径，243.4 B/条）；32B 布局后 203.84 MB / 235.7 B/条。官方 Go `heap_alloc` 167.5 MiB（≈202.4 B/条，口径不同）——按每规则字节，我们仍高约 **16.5–20.3%**；**≤220 B/规则的目标尚未达到**。不能写成“内存全面更省”，两条尺分量的是不同的东西。
- **代理定制比官方更深**：官方只镜像 **TLS ClientHello**，HTTP/2 明文仍是 Go 标准库指纹；ZEN-RS 同时镜像 **TLS + HTTP/2 全层指纹**，并把 **HTTP/1.1 原始请求行与请求头按原字节动态直通**（大小写、顺序、空格、重复行、`Connection` 语义尽量不动）——不是重新编码一个“像浏览器”的请求，而是尽量让经过代理的流量保持原来的包形态，以减少被防火墙/风控“看出发夹”的额外差异（见下文源码对照）。

> 上游归属：本项目从 [irbis-sh/zen-desktop](https://github.com/irbis-sh/zen-desktop)（MIT License，Copyright (c) 2026 Irbis & Zen contributors）移植并持续跟进；Go 语义基线为 [wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus) v3.2.3（基于官方 v0.25.1）。官方发布参照 **v0.31.2 `16cbee0`**；官方 `master` 比它更新（`cda33d2`），未纳入本次基准。

---

### 一张表看懂 ZEN-RS vs 官方 Zen Desktop 最新版（v0.31.2）

实测条件：同一台 Windows x64 机器、同一 11 个列表文件（52,430,086 B）、同一 33,303 URL 语料 / 33,303 条 `full_x`（Script + cross-site 形状）、同一请求头；**2026-12-17 01:11–01:12 同窗 ABBA**（官方 → T1 → T1 → 官方，1 quad，每臂 2 个独立进程、每次 3 轮 × 33,303 = 99,909 样本）。**T1 是 v0.3.0 的引擎底座**（flat-first + 精确 `$cookie` 索引；其后并入的 32B 布局只降内存、不改变语义，延迟无一致回退）；v0.4.1 没有重跑官方同窗 ABBA。**不同窗口的绝对 µs 不能直接相减。**

| 指标 | 官方 Zen Desktop v0.31.2 | ZEN-RS（当前引擎） | 对比 / 判读 |
|---|---:|---:|---|
| **请求匹配均值**（`full_x`，同窗） | **103.83 µs**（p50 62.95 / p95 315.9） | **82.53 µs**（p50 57.60 / p95 226.85） | **0.795×，低 20.5%，吞吐约 1.26×**；p50 −8.5%、p95 −28.2% |
| p50 / p95 | 62.95 / 315.9 µs | 57.60 / 226.85 µs | 中位略快、长尾更短；p99 未测 |
| **装载 + 收尾**（同语料，同窗） | **727.4 ms**（load 639.1 + finalize 88.3） | **1,751.1 ms**（load 920.3 + finalize 830.8） | **2.41×，慢约 1.02 s**——这是当前最明显落后项；官方在 load 期并发建树，我们把建树放在 finalize |
| **整进程工作集**（3 轮匹配后） | **406.2 MiB** | **254.2 MiB** | **低 37.4%**（约 −152 MiB） |
| **整进程私有提交** | **443.3 MiB** | **257.6 MiB** | **低 41.9%**（约 −186 MiB） |
| **规则数据活堆 / 每规则** | `heap_alloc` **167.5 MiB** ≈ **202.4 B/条**（Go 运行时堆口径） | T1：**210.49 MB / 243.41 B·条⁻¹**；32B 后：**203.84 MB / 235.72 B·条⁻¹** | Rust **高 16.5–20.3%**（口径不同，但确实更高）；≤220 B/规则**未达**（差 15.7 B） |
| **实装规则数 / 解析失败** | stored **867,567** | **864,775**；parse_errors 2,389 | 官方 stored 多 2,792 条（+0.32%）；ZEN-RS 不宣称“多装规则” |
| **判定一致性**（blocked / redirected） | 5,559 / 899 | **5,560 / 901** | 官方项全覆盖，Rust 多拦 1 条、多改写 2 条；32B 后 11 形状 TSV / verdict / detail 逐字节同基线 |

**读表要点（不夸大）**

- **速度来自同窗直接对照**：82.53 vs 103.83 µs 是 01:11–01:12 同一窗口的 ABBA 均值，不是跨窗拼接；历史同向证据（0.89–0.91× 旧窗）与 32B 后的无回退结果见 [docs/COMPARISON_OFFICIAL.md](docs/COMPARISON_OFFICIAL.md)。**32B 布局**独立复验为延迟无一致回退（CI 均跨 0），不额外宣称“更快”。
- **内存分两把尺**：任务管理器式的整进程工作集/私有提交低 37–42%；但**引擎规则数据本身每规则仍高约 16.5–20.3%**（官方 `heap_alloc` 是 Go 运行时堆分配字节，Rust live heap 是规则引擎活堆，两者口径不同）。如果只看“引擎数据”，现在还不能说比官方省。
- **冷启动是短板**：同窗总耗时约 2.41×（多约 1.02 s）。近期版本已把 finalize 从旧基线大幅压低；v0.4.1 的 O2 并行 badfilter 继续改善收尾（方向 −4%～−9%，未同窗重测），夜间最终组合在另一窗测得 70.19 µs / 1,280.1 ms（仅趋势，不与官方 103.83 µs / 727.4 ms 直接相减）。
- **口径**：官方侧是其 `cmd/zenbench` 薄壳进程内调用生产引擎（完整 GUI 未运行）；Rust 侧是独立 diag/harness（headless；非完整 GUI 长稳）。同窗测试时用户真机 exe 同时运行（CPU 均值 31.5–46.8%、峰值 59.9–74.7%），**不是严格静默窗**；同窗只有 1 quad、n=2/臂。绝对 µs 会随窗口漂移，请引用相对 Δ 与区间。

---

### 🛡️ 代理深度定制：为什么“原包”比“像浏览器的包”更难被看穿

HTTPS 过滤必须在代理处解密（不解密就只能做纯隧道，无法按 URL/内容过滤）。**解密之后的出站请求，才是官方与 ZEN-RS 拉开差距的地方。**

#### 官方 v0.31.2 是怎么做的（源码级对照）

- **TLS 只镜像 ClientHello**：官方用 uTLS 读取并重放浏览器自己的 ClientHello（`internal/proxy/clienthello.go:64-95`，`AllowBluntMimicry`、保留未知扩展、去掉 PSK、只留首个 classical key share）；其源码注释明确写着：**“The HTTP/2 fingerprint (SETTINGS, window sizes, header order) is still Go's.”**（`internal/proxy/clienthello.go:22-28`）——HTTP/2 明文仍是 Go 标准库的指纹，不是浏览器的。
- **HTTP/1.1 用 `net/http` 重新编码**：官方 MITM 后用 Go 的 `http.Transport` / `http.Request.Write` 重新序列化出站请求：头名被 canonical 化（如 `sec-fetch-site` → `Sec-Fetch-Site`）、头顺序被 Go 按 key 重排、原始 OWS/重复行/原始大小写丢失；WebSocket 握手同样经 `req.Write` 重新生成（`internal/proxy/proxy.go:108-116, 418-487`；`internal/proxy/websocket.go:81-110`）。功能上完全正常，但在防火墙/风控视角，这些“浏览器不会有的规范化差异”就是额外的可识别信号。
- **没有内置上游代理链**：官方 v0.31.2 源码中没有 HTTP/HTTPS/SOCKS5 上游链实现（仅 `http.Transport` 的默认行为；源码审计）。

#### ZEN-RS 是怎么做的（能不改就不改，能不动就不动）

1. **HTTP/1.1 原始头逐字节动态直通**（`crates/zen-net/src/proxy/raw_head.rs`）
   - 在 hyper 解析请求之前捕获原始请求行与全部请求头字节；出站时优先直接重放原字节：**原请求行、原头顺序、原大小写、原 OWS、原重复行**全部保留。
   - 直连且 URL 未改时，请求行逐字节保留（包括 `/a/../b`、反斜杠、原始 UTF-8、`*` 等）；过滤器只改 path/query 时只重写请求行；只有 scheme/host/port 真变了才走重建。
   - 头行只删真正的连接级头（`Keep-Alive`、`Proxy-Connection`、`Proxy-Authenticate`、`Proxy-Authorization`、`Upgrade` 等）；`Connection` 行**原样保留**（含其列出的自定义头），不擅自补缺失的 `Connection`；`Transfer-Encoding`/`Trailer` 等按原样；`Proxy-Authorization` 单独处理；绝不主动加 `Via`、不重排、不改写原始头值。
   - **过滤器差分也落在原字节上**：允许的安全改动只有“删若干头 + 单个 Cookie 值替换”原地表达；需要新增头、改其他头值、改 authority 或遇到 `upgrade`/chunked `TE` 等语义变化 → 回退到等价重建，保证语义正确优先。回退原因全部落日志（`raw_head_tainted reason=…` / `event=raw_head_captured`），不静默降级。
   - 连接池复用：新建出站 h1 连接时用原字节计划重写；复用连接上的第 2+ 个请求通过 `HeaderCaseMap` 保留原头名大小写重建（等价路径）。原始请求需要特别保留时由 `raw_requires_passthrough` 强制走新建/不池化，避免“复用连接上换不了头”的污染。
   - **WebSocket/WSS 握手**同样优先重放原始握手头字节（`crates/zen-net/src/proxy/websocket.rs`），而不是用 Go 式 `Write` 重新生成。
2. **TLS + HTTP/2 全层指纹镜像**（不只是 ClientHello）
   - 出站 TLS ClientHello 镜像入站浏览器自己的结构；真机 e2e 实测出站 JA3 与直连一致。
   - 出站 HTTP/2 按捕获的浏览器参数重建：SETTINGS 六值及顺序、窗口增量、伪头顺序、常规头顺序、HEADERS 优先级字段、1xx 中间响应等；帧级回归用例通过，真机单点复测未见帧序错误（与 Go 原版的帧级真机对照仍未取得——见“边界”）。
3. **上游代理链**：HTTP / HTTPS / SOCKS5 / SOCKS5H，可选鉴权，单跳，应用内设置；所有代理流量可再经自己的 Clash / sing-box / 机场节点，且**没有静默直连降级**——该走上游就走上游。

#### 官方 v0.31.2 vs ZEN-RS（代理定制）

| 能力 | 官方 v0.31.2 | ZEN-RS |
|---|---|---|
| TLS ClientHello 指纹镜像（uTLS 重放浏览器自己的结构） | ✅ | ✅ |
| HTTP/2 协议层指纹镜像（SETTINGS / 窗口 / 伪头与头顺序 / 优先级等） | ❌ 明文仍是 Go 标准库指纹（源码注释自认） | ✅ 入站捕获 → 出站重建 |
| HTTP/1.1 请求行 / 请求头原始字节（大小写、顺序、空格、重复行） | ❌ `net/http` 重新编码、canonical 化并排序 | ✅ 动态原包直通；语义变化时才回退重建 |
| WebSocket 握手原字节 | ❌ `req.Write` 重新生成 | ✅ 原始握手头重放（可安全表达时） |
| 上游代理链（HTTP/HTTPS/SOCKS5/SOCKS5H + 鉴权） | ❌ 无内置实现 | ✅ |
| 运行形态 | Go + Wails + WebView2，依赖系统 WebView2 运行时 | 单进程 Rust + egui，不依赖 WebView2 |
| 风险结果 | — | 均不承诺“不被风控”；ZEN-RS 目标是消除可避免的规范化差异，不是绕过风控的保证 |

**“原包”的边界（先讲清）**

- 这里的“原包”指：**在必须 MITM 解密之后，HTTP/1.1 的请求行与头按原字节重放；TLS/h2 按原指纹参数重构成出站连接**。它不是“不解密的纯隧道”，也不等于 TLS 密文逐字节相同（代理必须终止并重新发起 TLS）。
- 在必须改变语义时才重建（改 host/scheme/port、新增头、改其他头值、`Upgrade`/chunked TE/obs-fold 等）；每一次回退都可从日志追溯；重建路径仍保留原头名大小写顺序（`HeaderCaseMap`）并保证判定一致。
- **官方 v0.31.2 的源码审计如上；官方 `master`（`cda33d2`，比 v0.31.2 晚 11 个提交，其中 4 个与代理相关——上游重传、按应用路由等）未纳入本次对比与基准**。官方后续可能补齐同类能力，结论仅对 `16cbee0` 负责。
- 未做真实浏览器整轮长测与真实风控 A/B；不会用“封号率下降 X%”这类无法证实的口径。我们只提供机制差异、可复现测试与源码指针，让读者自行判断。

---

### 📦 下载与安装

最新版：**v0.4.1（2026-12-17）** → [Releases](https://github.com/wlfzsd/ZEN-RS/releases)

- 资产：`zen-plus-rs-v0.4.1-windows-x64.exe`（**21,413,376 B**）；SHA256：`9e5c1ac2d0328b9b87f4f70ea1d28f3e07edf71b8a16c1551aa132d0c6729e41`；同页附 `SHA256SUMS.txt`。
- 旧版本（v0.4.0 / v0.3.0 / v0.2.0）资产保留在同一 Releases 页面，供回退。
- 这是**直接可运行的单个 exe**，无安装器。首次使用按界面提示安装/信任 CA；程序不会静默改系统设置。
- **升级**：先退出正在运行的 ZEN-RS，用新 exe 替换旧文件再启动；配置与数据沿用 `%AppData%\Zen`、`%LocalAppData%\Zen`（`ZEN_PLUS_CONFIG_DIR` / `ZEN_PLUS_DATA_DIR` 可覆盖）。不覆盖正在运行的 exe。
- **自更新（v0.4.0 起）**：内置检查更新；`Automatic` 策略自动下载 + SHA256 校验 + 暂存，**不自动替换运行中的 exe**；`Prompt` 只提示。校验不通过不会落盘。
- **开机自启**：`--autostart on|off|status` 写入 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 的 `Zen` 值（真实注册表项，可逆；测试结束/卸载用 `off` 清除）。托盘左键 / 菜单「显示窗口」恢复并前置窗口，不永久置顶。
- **隔离调试实例**（v0.4.1 起）：`--debug-instance --data-dir <目录> --port 0` 跳过单实例互斥，不唤醒、不激活、不弹起正在运行的正式实例；适合测试多开。`--data-dir` 只隔离数据目录，配置/CA 请另配 `ZEN_PLUS_CONFIG_DIR` 与 `--ca-dir`，勿用默认配置/CA。
- 其他入口：`--start`（启动并开启系统代理）、`--headless`（无窗口，不改系统代理）、`--version`、`--help`。
- 运行中请勿双开正式实例；被测 / 调试请用 `--debug-instance`。

```powershell
# 启动（正常桌面）
.\zen-plus-rs-v0.4.1-windows-x64.exe

# 校验下载
Get-FileHash -Algorithm SHA256 .\zen-plus-rs-v0.4.1-windows-x64.exe
```

### 本地构建（Windows）

要求：Windows 10/11 x64、VS2019/VS2022 MSVC Build Tools + Windows SDK 10、PowerShell 7（`pwsh`）、Rust 工具链（实测 `rustc 1.100.1`，`x86_64-pc-windows-msvc`）。依赖已 vendor 在 `third_party/`，默认离线可构建。

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 check --workspace
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 test  --workspace --features zen-filter/real-rules
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 build --release   # target\release\zen-plus-rs.exe
```

工作区路径含中文时，按 `docs/RELEASE_PROCESS.md` 设置纯 ASCII 的 `CARGO_TARGET_DIR` 再构建。

### 📚 验证、文档与边界

- 完整对比方法、原始数据与历史窗口：**[docs/COMPARISON_OFFICIAL.md](docs/COMPARISON_OFFICIAL.md)**；架构与数据流：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。
- 版本内容与已知取舍：[CHANGELOG.md](CHANGELOG.md)、[docs/PENDING_DECISIONS.md](docs/PENDING_DECISIONS.md)；发布流程：[docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md)；自更新：[docs/SELFUPDATE.md](docs/SELFUPDATE.md)。
- **未合入 / 未默认启用**（不夸大）：E1 raw 压缩默认启用（自测内存 −33.6 MB，但独立 ABBA 出现 full_x +2.37%、bare +4.68%、finalize +20–31%，未过“匹配速度不变或更快”门，保持 opt-in）；P1-a 树列压缩（−10.3 MB，但延迟 +7–15%）；leaf_off（−3.4 MB，延迟 +7.6%）；B05 等。逐项见 [docs/PENDING_DECISIONS.md](docs/PENDING_DECISIONS.md)。
- **未验证 / 已知边界**：官方完整 GUI 与真实浏览器端到端未跑（官方 `-start` 会写系统代理/装 CA，未在测试机启用）；同窗 ABBA 仅 1 quad、n=2/臂且非严格静默窗；官方 `master cda33d2` 未测；没有 87 万条真实配置 24 小时长稳——历史 2 小时泄漏对照用的是 3,144 条规则沙箱；未做逐请求 profile；与 Go 原版的 HTTP/2 帧级真机对照尚未取得；真实风控 A/B 未做。
- **版本口径**：v0.3.0 是夜间 6 项 + 32B 的发布；v0.4.0 在其上加 i18n（12 语种全 UI）、selfupdate、HEAD-abort 与文档修复；v0.4.1 加托盘恢复/前置修复、`--debug-instance` 与 O2 并行 badfilter；**v0.4.0/v0.4.1 未改规则引擎/判定语义（v0.4.1 的 O2 只改 finalize 并行读扫描），未重跑整套性能基准**，所以上表的匹配/内存数字沿用 T1 / v0.3.0 锚点并已逐处标明。

### License

MIT（保留上游 [LICENSE](LICENSE)）。上游项目：[irbis-sh/zen-desktop](https://github.com/irbis-sh/zen-desktop) • [irbis.sh](https://irbis.sh/zen)；Go 语义基线：[wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus)。

---

<a id="english"></a>

## English

# ZEN-RS: faster than the official latest release, ~40% lighter as a process, and giving “raw packets” back to your traffic

**ZEN-RS is a Rust rewrite of [Zen](https://github.com/irbis-sh/zen-desktop)** — a single-process native desktop app (egui, no WebView2 / Edge dependency) covering the filtering engine, system proxy, HTTPS MITM, HTTP/2 and desktop UI.

On the same Windows x64 machine, the same 13 filter lists (864,775 rules), the same **33,303 real URLs** and the same request headers, in a **same-window ABBA run against the latest official release, Zen Desktop v0.31.2 (`16cbee0`)**:

- **Faster request processing**: mean matching **82.53 µs** vs official **103.83 µs** — mean **20.5% lower** (0.795×), ~**1.26×** throughput; p95 226.85 µs vs 315.9 µs (−28.2%).
- **~40% lighter as a process**: working set **254.2 MiB** vs **406.2 MiB** (−37.4%); private commit **257.6 MiB** vs **443.3 MiB** (−41.9%).
- **The rule data itself is not smaller — stated plainly**: Rust live heap is 210.49 MB (T1; 243.4 B/rule), reduced to 203.84 MB / 235.7 B/rule after the 32B layout. Official Go `heap_alloc` is 167.5 MiB (≈202.4 B/rule; different accounting). Per-rule bytes are still **~16.5–20.3% higher** on our side and the ≤220 B/rule goal is **not met**. Do not read the process-level win as “less memory everywhere”.
- **Deeper proxy customization than official**: official mirrors only the **TLS ClientHello**; its HTTP/2 plaintext is still the Go stdlib fingerprint. ZEN-RS mirrors **both TLS and HTTP/2 fingerprints** and forwards **HTTP/1.1 request-line/header bytes in their original form** (case, order, whitespace, duplicate lines and `Connection` semantics untouched wherever possible). We do not re-encode a “browser-looking” request; we try to keep the original packet shape across the proxy, removing avoidable normalization differences that firewalls/risk-control can notice (source comparison below).

> Attribution: ported from [irbis-sh/zen-desktop](https://github.com/irbis-sh/zen-desktop) (MIT License, Copyright (c) 2026 Irbis & Zen contributors) and continuously tracking it; Go semantics baseline: [wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus) v3.2.3 (based on official v0.25.1). Official reference: **v0.31.2 `16cbee0`**; official `master` (`cda33d2`) is newer and not part of this benchmark.

---

### ZEN-RS vs the latest official Zen Desktop (v0.31.2) at a glance

Conditions: same Windows x64 host, same 11-cache-file corpus (52,430,086 B), same 33,303-URL corpus / `full_x` shape (Script + cross-site), same headers; **same-window ABBA on 2026-12-17 01:11–01:12** (official → T1 → T1 → official, 1 quad, 2 separate processes per arm, 3 rounds × 33,303 = 99,909 samples per process). **T1 is the v0.3.0 engine baseline** (flat-first + exact `$cookie` index; the later 32B layout only reduces memory without semantic change and shows no consistent latency regression). v0.4.1 has **not** re-run the official same-window ABBA. Absolute µs across different windows must not be subtracted.

| Metric | Official Zen Desktop v0.31.2 | ZEN-RS (current engine) | Verdict |
|---|---:|---:|---|
| **Mean request match** (`full_x`, same window) | **103.83 µs** (p50 62.95 / p95 315.9) | **82.53 µs** (p50 57.60 / p95 226.85) | **0.795×, 20.5% lower, ~1.26× throughput**; p50 −8.5%, p95 −28.2% |
| **Load + finalize** (same corpus/window) | **727.4 ms** (load 639.1 + finalize 88.3) | **1,751.1 ms** (load 920.3 + finalize 830.8) | **2.41×, ~1.02 s slower** — our clearest gap; official builds its tree concurrently during load, we do it in finalize |
| **Process working set** (after 3 rounds) | **406.2 MiB** | **254.2 MiB** | **−37.4%** (~−152 MiB) |
| **Process private commit** | **443.3 MiB** | **257.6 MiB** | **−41.9%** (~−186 MiB) |
| **Rule-data live heap / per rule** | `heap_alloc` **167.5 MiB** ≈ **202.4 B/rule** (Go runtime heap) | T1: **210.49 MB / 243.41 B·rule⁻¹**; after 32B: **203.84 MB / 235.72 B·rule⁻¹** | Rust is **16.5–20.3% higher** (different accounting, but still higher); ≤220 B/rule **not met** (15.7 B short) |
| **Stored rules / parse errors** | **867,567** | **864,775**; parse_errors 2,389 | Official stores 2,792 more (+0.32%); we do not claim “loads more rules” |
| **Decision parity** (blocked / redirected) | 5,559 / 899 | **5,560 / 901** | Official set covered; Rust blocks +1, redirects +2; after 32B, 11 shapes byte-identical TSV / verdict / detail |

**How to read it**

- **Speed is a same-window direct comparison**: 82.53 vs 103.83 µs comes from the 01:11–01:12 ABBA mean, not stitched across windows; see [docs/COMPARISON_OFFICIAL.md](docs/COMPARISON_OFFICIAL.md) for historical windows and the 32B no-regression verification. The 32B layout showed no consistent latency regression (all CIs cross zero); we do not claim it as a speed-up.
- **Two different memory rulers**: process WS/private are 37–42% lower; **per-rule engine data is still ~16.5–20.3% higher** (official `heap_alloc` counts Go runtime heap allocations, Rust live heap counts rule-engine live heap). On engine data alone, we are not yet smaller.
- **Cold start is our weak spot**: total 2.41× (≈1.02 s more). Later releases have cut finalize substantially; v0.4.1’s O2 parallel badfilter further improves finalize (−4% to −9% direction, not re-measured in the same window). A separate night-window combination measured 70.19 µs / 1,280.1 ms — trend only, never subtract it from official 103.83 µs / 727.4 ms.
- **Scope**: official numbers come from its `cmd/zenbench` thin shell calling the production engine in-process (no full GUI); Rust numbers come from a headless diag/harness (not a full GUI soak). During the same-window run the user’s live exe was running (CPU mean 31.5–46.8%, peak 59.9–74.7%), so this is **not a strict quiet window**; 1 quad, n=2 per arm. Quote relative deltas and ranges, not stable absolute constants.

---

### 🛡️ Deep proxy customization: why “original packets” are harder to single out than “browser-like packets”

HTTPS filtering requires terminating TLS at the proxy (without decryption you can only run an opaque tunnel and cannot filter by URL/content). **The re-originated outbound request is where official and ZEN-RS diverge.**

#### What official v0.31.2 does (source-level)

- **TLS: ClientHello only** — uTLS replays the browser’s own ClientHello (`internal/proxy/clienthello.go:64-95`; `AllowBluntMimicry`, preserve unknown extensions, drop PSK, keep only the first classical key share). Its own source comment states: **“The HTTP/2 fingerprint (SETTINGS, window sizes, header order) is still Go's.”** (`internal/proxy/clienthello.go:22-28`) — HTTP/2 plaintext remains the Go stdlib fingerprint, not the browser’s.
- **HTTP/1.1 is re-encoded by `net/http`** — outbound requests are re-serialized by Go’s `http.Transport` / `http.Request.Write`: header names are canonicalized (e.g. `sec-fetch-site` → `Sec-Fetch-Site`), header order is sorted by key, original OWS / duplicate layout / raw casing are lost; WebSocket handshakes are re-generated via `req.Write` as well (`internal/proxy/proxy.go:108-116, 418-487`; `internal/proxy/websocket.go:81-110`). Functionally correct, but to a firewall/risk-control those are extra normalization differences a real browser never sends.
- **No built-in upstream proxy chain** — official v0.31.2 has no HTTP/HTTPS/SOCKS5 chaining implementation (source audit).

#### What ZEN-RS does (don’t change what needn’t be changed)

1. **HTTP/1.1 raw-head dynamic passthrough** (`crates/zen-net/src/proxy/raw_head.rs`)
   - Captures the original request line and every header byte *before* hyper parses the request; outbound prefers replaying those bytes: **original request line, header order, raw casing, OWS and duplicate lines preserved**.
   - On a direct request with unchanged URL the request line is byte-identical (including `/a/../b`, backslashes, raw UTF-8, `*`); when a filter changes only path/query we rewrite just the request line; only an actual scheme/host/port change triggers rebuild.
   - Header lines: only genuine hop-by-hop headers (`Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`, `Upgrade`, …) are removed. `Connection` is kept as-is (including any custom tokens it lists); a missing `Connection` is not invented; `Transfer-Encoding`/`Trailer` kept; `Proxy-Authorization` handled separately. No `Via` injection, no reordering, no header-value rewriting.
   - **Filter deltas stay on the original bytes**: the only in-place changes allowed are “delete headers + replace a single Cookie value”; new headers, other value changes, authority changes, `Upgrade` / chunked `TE` etc. fall back to an equivalent rebuild (semantics first). Every fallback is logged (`raw_head_tainted reason=…` / `event=raw_head_captured`) — never silent.
   - Pooled connections: new outbound h1 connections use the raw plan; 2nd+ requests on a reused connection preserve original header-name casing via `HeaderCaseMap` (equivalent rebuild); `raw_requires_passthrough` forces a fresh connection when raw form must be kept.
   - **WebSocket/WSS handshakes** likewise replay original handshake header bytes where safe (`crates/zen-net/src/proxy/websocket.rs`), instead of Go-style `Write` re-serialization.
2. **TLS + HTTP/2 full-stack fingerprint mirroring** (not ClientHello only)
   - Outbound TLS ClientHello mirrors the browser’s own structure; real-machine e2e verified outbound JA3 matches direct connections.
   - Outbound HTTP/2 is rebuilt from captured browser parameters: six SETTINGS values and their order, window updates, pseudo-header order, regular header order, HEADERS priority fields, 1xx forwarding, etc. Frame-level regression tests pass; single-point real-machine retests show no frame-order errors (a frame-level real-machine comparison against Go upstream has not yet been obtained — see Boundaries).
3. **Upstream proxy chain**: HTTP / HTTPS / SOCKS5 / SOCKS5H, optional auth, single hop, in-app settings; all proxied traffic may ride your own Clash / sing-box / airport node, with **no silent direct fallback**.

#### Official v0.31.2 vs ZEN-RS (proxy)

| Capability | Official v0.31.2 | ZEN-RS |
|---|---|---|
| TLS ClientHello fingerprint mirroring (uTLS replay of the browser’s own structure) | ✅ | ✅ |
| HTTP/2 protocol-layer fingerprint mirroring (SETTINGS / windows / pseudo & header order / priority…) | ❌ still Go stdlib fingerprint (their own source comment) | ✅ captured inbound → rebuilt outbound |
| HTTP/1.1 request-line / header raw bytes (case, order, OWS, duplicates) | ❌ re-encoded & canonicalized/sorted by `net/http` | ✅ dynamic raw passthrough; rebuild only on semantic change |
| WebSocket handshake raw bytes | ❌ regenerated via `req.Write` | ✅ raw handshake replay when expressible safely |
| Upstream proxy chain (HTTP/HTTPS/SOCKS5/SOCKS5H + auth) | ❌ no built-in implementation | ✅ |
| Runtime | Go + Wails + WebView2 | single-process Rust + egui, no WebView2 |
| Risk outcome | — | neither offers a “never flagged” guarantee; ZEN-RS aims to eliminate avoidable normalization differences, not to defeat risk-control |

**Boundaries of “original packet”**

- “Original packet” here means: **after the necessary MITM termination, HTTP/1.1 request line and headers are replayed from original bytes; TLS/h2 parameters rebuild the outbound connection to mirror the browser**. It is not an opaque non-decrypting tunnel, and TLS ciphertext is not identical byte-for-byte (the proxy must terminate and re-originate TLS).
- Rebuild happens only when semantics require it (host/scheme/port change, added headers, other header changes, `Upgrade` / chunked TE / obs-fold, …); every fallback is traceable in logs; rebuild still preserves original header-name casing (`HeaderCaseMap`) and decision parity.
- **Official audit covers v0.31.2 `16cbee0`; official `master` (`cda33d2`, 11 commits newer, 4 proxy-related — upstream retransmit, per-app routing, etc.) is not part of this comparison or benchmark.** Official may close these gaps later; claims are only about `16cbee0`.
- No full real-browser soak or real risk-control A/B was run; we will not claim “bans reduced by X%”. We provide mechanisms, reproducible tests and source pointers; judge for yourself.

---

### Download & install

Latest: **v0.4.1 (2026-12-17)** → [Releases](https://github.com/wlfzsd/ZEN-RS/releases)

- Asset: `zen-plus-rs-v0.4.1-windows-x64.exe` (**21,413,376 B**); SHA256 `9e5c1ac2d0328b9b87f4f70ea1d28f3e07edf71b8a16c1551aa132d0c6729e41`; `SHA256SUMS.txt` on the same page.
- Older assets (v0.4.0 / v0.3.0 / v0.2.0) remain published for rollback.
- A single runnable exe, no installer. First run follows UI prompts to install/trust the CA; nothing silently changes system settings.
- **Upgrade**: exit the running ZEN-RS, replace the exe, start again; config/data stay in `%AppData%\Zen` and `%LocalAppData%\Zen` (override with `ZEN_PLUS_CONFIG_DIR` / `ZEN_PLUS_DATA_DIR`). We never overwrite a running exe.
- **Self-update (v0.4.0+)**: built-in check; `Automatic` downloads, verifies SHA-256 and stages the file — it **does not auto-replace the running exe**; `Prompt` only notifies.
- **Autostart**: `--autostart on|off|status` writes the real `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `Zen` (reversible; `off` removes it). Tray click / “Show window” restores and raises the window without permanent always-on-top.
- **Isolated test instance (v0.4.1+)**: `--debug-instance --data-dir <dir> --port 0` skips the single-instance mutex and never wakes/activates/raises the live main instance; good for parallel testing. `--data-dir` isolates data only — also set `ZEN_PLUS_CONFIG_DIR` and `--ca-dir`, never use the default config/CA in tests.
- Other entry points: `--start` (start and enable system proxy), `--headless` (no window, no system proxy), `--version`, `--help`. Do not run two normal instances; use `--debug-instance` for tests.

```powershell
.\zen-plus-rs-v0.4.1-windows-x64.exe
Get-FileHash -Algorithm SHA256 .\zen-plus-rs-v0.4.1-windows-x64.exe
```

### Build from source (Windows)

Windows 10/11 x64, VS2019/VS2022 MSVC Build Tools + Windows SDK 10, PowerShell 7 (`pwsh`), Rust toolchain (tested `rustc 1.100.1`, `x86_64-pc-windows-msvc`). Dependencies are vendored under `third_party/`; offline builds work by default.

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 check --workspace
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 test  --workspace --features zen-filter/real-rules
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 build --release   # target\release\zen-plus-rs.exe
```

For paths containing non-ASCII characters, set an ASCII `CARGO_TARGET_DIR` first (see `docs/RELEASE_PROCESS.md`).

### Verification, docs & limitations

- Full methodology, raw data and historical windows: **[docs/COMPARISON_OFFICIAL.md](docs/COMPARISON_OFFICIAL.md)**; architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- Changes/trade-offs: [CHANGELOG.md](CHANGELOG.md), [docs/PENDING_DECISIONS.md](docs/PENDING_DECISIONS.md); release process: [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md); self-update: [docs/SELFUPDATE.md](docs/SELFUPDATE.md).
- **Not merged / not default**: E1 raw compression default-on (measured −33.6 MB but independent ABBA showed full_x +2.37%, bare_x +4.68%, finalize +20–31% — fails the “same-or-faster matching” gate, stays opt-in); P1-a tree column compression (−10.3 MB but +7–15% latency); leaf_off (−3.4 MB, +7.6%); B05; etc. See [docs/PENDING_DECISIONS.md](docs/PENDING_DECISIONS.md).
- **Unverified / known limits**: no official full-GUI or real-browser end-to-end comparison (official `-start` writes system proxy/CA; not enabled on the test machine); same-window ABBA is 1 quad, n=2/arm and not strictly quiet; official `master cda33d2` untested; no 24h soak at 870k-rule real scale — the 2h leak control used a 3,144-rule sandbox; no per-request profile; no frame-level real-machine HTTP/2 comparison against Go; no real risk-control A/B.
- **Version scope**: v0.3.0 = night 6 items + 32B; v0.4.0 adds i18n (12 locales, full UI), self-update, HEAD-abort and doc fixes; v0.4.1 adds tray restore/raise fix, `--debug-instance` and O2 parallel badfilter. **v0.4.0/v0.4.1 did not change rule-engine/decision semantics (v0.4.1 O2 only parallelizes read-only scan in finalize) and did not re-run the full benchmark**, so the matching/memory numbers above use the T1 / v0.3.0 anchors, clearly marked as such.

### License

MIT (upstream [LICENSE](LICENSE) preserved). Upstream: [irbis-sh/zen-desktop](https://github.com/irbis-sh/zen-desktop) • [irbis.sh](https://irbis.sh/zen); Go semantics baseline: [wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus).
