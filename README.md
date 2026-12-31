<div align="center">

# ZEN-RS

**中文** | [English](#english)

</div>

---

## 中文

# ZEN-RS：系统级去广告，请求更快、常驻更省，也更接近真实浏览器流量

ZEN-RS 是 [zen-desktop](https://github.com/irbis-sh/zen-desktop) 的 Rust 重写增强版，一个运行在 Windows 上的系统级去广告与隐私代理。开启后，浏览器、桌面应用和下载器走系统代理的 HTTP / HTTPS 流量都会经过过滤：广告、跟踪脚本、统计像素、跟踪参数和恶意域名会被拦下；HTTPS 也能解密检查、注入脚本和改写响应。

它和 [zen-desktop](https://github.com/irbis-sh/zen-desktop) 最新发布版 v0.31.2 使用同一套规则语义（Go 语义基线为 [wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus) v3.2.3；实际入库条目数有差异，见下文 ‡），但用原生 Rust 单进程和自带的 egui 界面实现，不依赖 WebView2 / Edge，也不需要安装器。

### 它能解决什么问题

- **想给整台电脑去广告**：不是只清浏览器扩展里的广告，而是接管系统代理，让浏览器、桌面应用、下载器里走代理的请求都经过过滤。
- **想要完整规则能力**：支持 ABP / uBlock / AdGuard 系规则——网络拦截、例外白名单、脚本注入、响应改写、去掉跟踪参数、清理 Cookie 等；订阅列表后台自动更新，不打断正在用的连接。
- **想过滤 HTTPS**：用共享 CA 或自建 CA 做中间人解密，HTTP/2 也在支持范围内。不会静默安装根证书，首次由你确认。
- **想接自己的出口**：内置上游代理（HTTP / HTTPS / SOCKS5 / SOCKS5H + 账号密码），可以接 Clash、sing-box 或机场节点；不会悄悄退回直连。
- **想要一个安静的桌面工具**：12 种界面语言、请求日志、过滤器 / 规则 / 设置页、托盘点击恢复窗口、开机自启（写真实注册表项，可一键撤销）、单实例、内置更新检查与校验后暂存（不自动替换运行中的程序）；`--debug-instance` 可以另开隔离测试实例，不抢正在运行的主程序焦点。

### 和 zen-desktop v0.31.2 的同口径实测

| 对比项 | [zen-desktop](https://github.com/irbis-sh/zen-desktop) v0.31.2 | ZEN-RS v0.4.1 | 结果 |
|---|---:|---:|---|
| **请求匹配速度**（33k full_x 均值；01:11 旧测） | 103.8 µs | **82.5 µs** | **ZEN-RS 低约 20%**（旧测；v0.4.1 未重测） |
| **请求后静置 10 秒：整进程工作集** | 427.71 MB | **291.90 MB** | **ZEN-RS 低 135.80 MB（−31.75%）** |
| **请求后静置 10 秒：整进程私有提交** | 466.87 MB | **297.37 MB** | **ZEN-RS 低 169.50 MB（−36.31%）** |
| **装载完成时：引擎净占用（工作集）** | 260.16 MB | 256.93 MB | 基本持平（−1.24%） |
| **装载 + 收尾耗时** | **702.2 ms** | 1,324.7 ms | zen-desktop 耗时约为 ZEN-RS 的 53% |
| **全流程峰值工作集** | 427.71 MB | **374.65 MB** | ZEN-RS 低 12.40%（ZEN-RS 的峰值出现在装载期，见 †） |
| **TLS 指纹**（**能力对比，非本轮实测**） | 只模仿 TLS 首包（ClientHello） | **TLS 首包 + HTTP/2 全层镜像** | **ZEN-RS** |
| **HTTP/1 请求“原包”**（**能力对比，非本轮实测**） | Go 重新编码：头顺序、大小写、空格会被规范化 | **原字节动态直通**：头顺序、大小写、空格、重复行都不动 | **ZEN-RS** |
| **上游代理链**（**能力对比，非本轮实测**） | 没有 | **HTTP / HTTPS / SOCKS5 / SOCKS5H + 鉴权** | **ZEN-RS** |
| **运行形态**（**能力对比，非本轮实测**） | Go + Wails + WebView2 | **Rust 单进程 + egui，无 WebView2** | **ZEN-RS** |

\* **测量方法与口径**：同一台 Windows 电脑；两边都以无界面引擎运行同一批 11 个列表（52,430,086 字节）和同一份 33,303 条网址；同样 2,000 次预热 + 3 轮请求；用同一个外部脚本按相同检查点读取系统计数；每边 4 个独立进程交错运行，每边另有 2 个空载基线进程（共 4 个）；测量窗 2026-12-17 22:19–22:23。工作集 = 任务管理器里的物理内存占用；私有提交 = 任务管理器里的“提交大小”；MB = 10^6 字节。请求速度沿用 2026-12-17 01:11 同一测速窗口的数字：当时 ZEN-RS 是 T1 集成树，早于 v0.4.1，是保守旧测；本轮没有重测 v0.4.1 的速度，82.5 µs 不代表 v0.4.1 的实测值。

† **峰值分时点**：ZEN-RS 在装载完成那一刻的峰值工作集已达 374.65 MB，高于 [zen-desktop](https://github.com/irbis-sh/zen-desktop) 的 294.39 MB（+27.27%）；全流程峰值则是 ZEN-RS 更低（−12.40%）。

‡ **规则数为什么不同**：同一批输入下，ZEN-RS 最终入库 864,775 条，zen-desktop 入库 867,567 条。差异来自解析语义：zen-desktop 会把 4,801 条带不支持修饰符的例外规则整条丢弃；ZEN-RS 的覆盖去重又折掉其中 1,601 条，所以 **zen-desktop 的例外规则比 ZEN-RS 少 3,200 条**。主规则方面，ZEN-RS 做覆盖去重后比 zen-desktop 少 5,992 条。不是换了输入语料；上表是整进程实测，不按每条规则换算。

§ **关于“每条规则多少字节”**：旧版曾把 202 字节/条（Go 运行时的已分配堆）与 236 字节/条（ZEN-RS 引擎自报的活堆）并列；两者统计口径不同、规则数也不同，不能相减，也不能当作实际内存差距。按任务管理器里的实际留存，ZEN-RS 更低：静置 10 秒后工作集 291.90 对 427.71 MB，私有提交 297.37 对 466.87 MB。

### 为什么说它把“原包流量”做得更彻底

代理最容易露馅的地方，不是能不能联网，而是**出站请求和握手像不像浏览器自己发的**。[zen-desktop](https://github.com/irbis-sh/zen-desktop) v0.31.2 只补了一半，ZEN-RS 把另一半补上了。

**1. HTTP/1.1 原始请求“原包直通”**

zen-desktop 在解密后会用 Go 的 `net/http` 重新编码请求：头名规范大小写（`sec-fetch-site` → `Sec-Fetch-Site`）、头顺序重新排序、多余空格被吃掉、重复行的位置也会变。功能上没问题，但防火墙和风控看到的就不再是浏览器原样发出的请求。

ZEN-RS 在解析之前先抓住浏览器发出的原始请求行和请求头，能原样就原样发出去：

- **头顺序、大小写、空格、重复行、`Connection` 写法全部保留**；不擅自补 `Connection`，不乱加 `Via`，不重排头。
- 过滤器要动的只有“删几个头、改一个 Cookie 值”时，**直接在这些原始字节上改**；只有真要改主机名、加新头等语义变化时，才回退到等价重建。
- WebSocket 握手同样优先**重放原始握手头**，不是重新写一遍；每次回退都有日志可查，不静默降级。

**2. TLS + HTTP/2 全层指纹还原**

- zen-desktop 用 uTLS 模仿浏览器的 **TLS 首包（ClientHello）**，但它的源码注释自己写着：**HTTP/2 的指纹（SETTINGS、窗口大小、头顺序）仍然是 Go 的**。
- ZEN-RS 两头都做：TLS 首包模仿浏览器；HTTP/2 的设置项、窗口、伪头与普通头顺序、优先级字段都按浏览器抓到的参数重建。真机验证过出站 TLS 指纹与直连一致，HTTP/2 帧级回归测试通过、真机单点复测无异常。
- 再叠加 HTTP/1 原包直通与 WebSocket 原握手，**从握手到请求头都尽量少留下“代理重打包”的痕迹**。

**3. [zen-desktop](https://github.com/irbis-sh/zen-desktop) 没有的：上游代理链**

HTTP / HTTPS / SOCKS5 / SOCKS5H，支持账号密码，单跳，应用内直接设置。系统级去广告和你自己的节点可以合在一个软件里，不用二选一，也不会悄悄直连。

**4. 原生 Rust，运行更轻**

Rust 单进程 + 自带 egui 界面，**不依赖 WebView2 / Edge**；zen-desktop 是 Go + Wails + WebView2，运行依赖更少。需要说明：上表的内存对比是无界面引擎，不含各自的图形界面和 WebView2。

**“原包”的边界**：HTTPS 要过滤就必须在代理处解密；“原包”指**解密之后**的 HTTP/1 请求行与请求头按原字节重放、TLS/HTTP/2 指纹按浏览器参数还原，不是不解密的纯隧道，也不等于 TLS 密文一模一样。我们没有做真实风控对照实验，不承诺“永不被识别”。

### [zen-desktop](https://github.com/irbis-sh/zen-desktop) 仍然占优、ZEN-RS 还差的地方

- **装载 + 收尾仍慢**：zen-desktop 702.2 ms（装载 621.2 + 收尾 81.0），ZEN-RS 1,324.7 ms（装载 941.8 + 收尾 382.9），zen-desktop 的耗时约为 ZEN-RS 的 53%。zen-desktop 在装载每个列表时就顺手建树；ZEN-RS 的 382.9 ms 收尾主要花在构建紧凑规则存储、覆盖去重与并行合并坏过滤器上。这是下一步重点。
- **正则编译对象更重**：zen-desktop 约 0.5–2 MB，ZEN-RS 约 34.66 MB。但这不是纯结构差距：zen-desktop 把 365 条正则类规则中的 128 条直接丢掉（121 条是不认识的修饰符、7 条 RE2 编译失败），只入库 214 条，例外规则还少 3,200 条。**用丢规则换内存不是我们想走的路。**
- **装载期峰值更高**：刚装载完时，ZEN-RS 的峰值工作集是 374.65 MB，高于 zen-desktop 的 294.39 MB（+27.27%）。请求跑完后，zen-desktop 的常驻内存反超到 427.71 MB。
- **规则集不完全等价**：ZEN-RS 入库 864,775 条，zen-desktop 867,567 条（差异见上文 ‡），不是逐条一一对应。

### 测量边界

这是无界面引擎的同口径测试，不是完整图形界面程序；只测了 33k full_x 与空载，5k 和其他请求形状没有测；单机单窗口、每边 4 个进程、静置 10 秒，不是 24 小时长稳；[zen-desktop](https://github.com/irbis-sh/zen-desktop) 的 master 比 v0.31.2 新 11 个提交，未纳入；请求速度沿用 T1 旧测，v0.4.1 本轮未重跑；真实浏览器整轮长测和真实风控 A/B 都没做。所有原始数据和口径见 [docs/COMPARISON_ZENDESKTOP.md](docs/COMPARISON_ZENDESKTOP.md)。

### 下载和开始用

**最新版 v0.4.10（2026-12-31）**：[Releases](https://github.com/wlfzsd/ZEN-RS/releases/tag/v0.4.10)

- 下载 `zen-plus-rs-v0.4.10-windows-x64.exe`（**21,588,992 字节**）；SHA256：`c168adb544535c485774a16223f2cd9ec7c871a626787d31149948ff37d11e51`（`SHA256SUMS.txt` 同页）。v0.4.10 继续按「转发保真」优化 TLS 1.3 细节：完整应答源站 KeyUpdate（旧写密钥回 update_not_requested 并轮换写方向）；入站 `supported_groups` 原样保留，只裁剪本端生成的 key_share 清单；票据命中/剩余/过期日志可观测。真实 ECH 仍未实现（仅 GREASE ECH 保形）；HTTP/3/QUIC 本版不实现，立项门槛见 `docs/H3_DECISION.md`；详见更新日志与已知限制。
- 直接运行，首次按界面提示信任 CA；无安装器，不静默改系统设置。
- 升级：**先退出旧版**，再打开新 exe；配置与数据沿用 `%AppData%\Zen`、`%LocalAppData%\Zen`。
- 开机自启：`--autostart on | off | status`（写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 的 `Zen` 值，`off` 撤销）。
- 想同时开调试实例：`--debug-instance --data-dir <独立目录> --port 0`（跳过单实例互斥，不抢主程序焦点；配置/CA 请另配 `ZEN_PLUS_CONFIG_DIR` 与 `--ca-dir`）。
- 自更新：内置检查 + 下载 + SHA256 校验 + 暂存，**不自动替换**正在运行的 exe；是否替换由你决定。
- 旧版本（v0.4.9 / v0.4.8 / v0.4.7 / v0.4.6 / v0.4.5 / v0.4.3 / v0.4.1 / v0.4.0 / v0.3.0 / v0.2.0）资产保留在 Releases 页面供回退。

```powershell
# 运行
.\zen-plus-rs-v0.4.10-windows-x64.exe

# 校验下载（应显示同一 SHA256）
Get-FileHash -Algorithm SHA256 .\zen-plus-rs-v0.4.10-windows-x64.exe
```

### 自己编译（Windows）

需要：Windows 10/11 x64、VS2019/2022 MSVC Build Tools + Windows SDK、PowerShell 7、Rust 工具链。依赖已自带，默认可离线构建。

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 build --release   # 产物：target\release\zen-plus-rs.exe
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 test --workspace --features zen-filter/real-rules
```

工作区路径含中文时，按 [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md) 设置纯英文的 `CARGO_TARGET_DIR` 再构建。

### 更多文档

- 完整对比数据、方法与所有限制：[docs/COMPARISON_ZENDESKTOP.md](docs/COMPARISON_ZENDESKTOP.md)（其中旧“202 对 236 字节/条”的跨口径段落已标注作废；本文同口径实测为当前结论）
- 架构：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)｜更新记录：[CHANGELOG.md](CHANGELOG.md)｜待定取舍：[docs/PENDING_DECISIONS.md](docs/PENDING_DECISIONS.md)
- 自更新说明：[docs/SELFUPDATE.md](docs/SELFUPDATE.md)｜发布流程：[docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md)

### 版本策略

ZEN-RS 使用自己的版本线（当前 **v0.4.10**），每个版本都在 Release 中写明更新内容，并同时上传最新成品 exe 与 `SHA256SUMS.txt`；版本号由构建写入程序（`--version` 可查）。对比基线版本写在本 README 与发布说明里。纯文档修订随 master 更新，不升版本、不发新 Release。

### License

- 上游代码及依据上游移植的既有部分仍按 MIT 提供（保留上游 [LICENSE](LICENSE)）；上游项目：[zen-desktop](https://github.com/irbis-sh/zen-desktop) • [irbis.sh](https://irbis.sh/zen)。
- 自 2026-12-20 起，由 wlfzsd 原创且有权许可的新增或修改部分适用 [MITNC-1.0](LICENSE-MITNC-1.0)（MIT + NO CLAUDE）：向非排除方提供 MIT 式许可，排除 Anthropic, PBC 及其关联方、代表其行事者、为其运行的产品/爬虫/模型等；完整定义、限制与例外以许可证原文为准。
- MITNC-1.0 属于 source-available（源代码可用）而非 OSI 开源许可；它不能撤回上游及既有 MIT 代码已授予的权利，也不禁止独立第三方为非 Anthropic 目的使用。`third_party/` 等第三方组件保留各自许可；含混合贡献的文件整体分发须同时满足两套许可。以上为仓库声明，不构成法律意见。
- Go 语义基线：[wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus)。

---

<a id="english"></a>

## English

# ZEN-RS: system-wide ad blocking — faster request matching, leaner long-run memory, and closer to real browser traffic

ZEN-RS is a Rust rewrite and enhancement of [zen-desktop](https://github.com/irbis-sh/zen-desktop): a system-wide ad-blocking and privacy proxy for Windows. Once enabled, HTTP and HTTPS traffic from browsers, desktop apps and downloaders goes through the filter: ads, tracking scripts, analytics pixels, tracking parameters and malicious domains are blocked, and HTTPS can be decrypted, inspected, rewritten or injected with scripts.

It follows the same rule semantics as [zen-desktop](https://github.com/irbis-sh/zen-desktop) v0.31.2 (with [wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus) v3.2.3 as the Go semantics baseline; actual stored rule counts differ, see ‡ below), but is built as a native single-process Rust app with its own egui interface — no WebView2 / Edge, no installer.

### What problems it solves

- **System-wide ad blocking, not just a browser extension**: once the system proxy is on, browsers, desktop apps and downloaders are all filtered.
- **Broad rule support**: ABP / uBlock / AdGuard-style rules — blocking, allowlists, script injection, response rewriting, tracking-parameter stripping, cookie cleanup; filter subscriptions refresh in the background without cutting live connections (new rules take effect on the next start).
- **HTTPS filtering**: local or shared CA for decryption; HTTP/2 is supported. It never silently installs a root certificate — you confirm on first use.
- **Bring your own upstream proxy**: built-in upstream proxy (HTTP / HTTPS / SOCKS5 / SOCKS5H + credentials) for Clash, sing-box or your own node; no silent fallback to direct.
- **A lightweight desktop tool**: 12 UI languages, request log, filters / rules / settings pages, tray click restores the window, autostart (a real registry value, one-click revert), single instance, built-in update check plus SHA256-verified staging (it never replaces the running exe by itself); `--debug-instance` launches an isolated test instance that never steals focus from your running main app.

### Same-ruler comparison with [zen-desktop](https://github.com/irbis-sh/zen-desktop) v0.31.2

| What | [zen-desktop](https://github.com/irbis-sh/zen-desktop) v0.31.2 | ZEN-RS v0.4.1 | Result |
|---|---:|---:|---|
| **Request match speed** (33k full_x mean; 01:11 old run) | 103.8 µs | **82.5 µs** | **ZEN-RS, ~20% lower** (old run; v0.4.1 not re-tested) |
| **After 3 rounds + 10 s idle: whole-process working set** | 427.71 MB | **291.90 MB** | **ZEN-RS, 135.80 MB lower (−31.75%)** |
| **After 3 rounds + 10 s idle: whole-process private commit** | 466.87 MB | **297.37 MB** | **ZEN-RS, 169.50 MB lower (−36.31%)** |
| **Right after load: engine net working set** | 260.16 MB | 256.93 MB | Essentially tied (−1.24%) |
| **Load + finalize time** | **702.2 ms** | 1,324.7 ms | zen-desktop takes ~53% of ZEN-RS’s time |
| **Whole-run peak working set** | 427.71 MB | **374.65 MB** | ZEN-RS, 12.40% lower (ZEN-RS peak occurs during load; see †) |
| **TLS fingerprint** (**capability comparison, not measured this round**) | First TLS packet (ClientHello) only | **TLS + full HTTP/2 fingerprint mirroring** | **ZEN-RS** |
| **HTTP/1 “raw packet”** (**capability comparison, not measured this round**) | Re-encoded by Go: header order/casing/spacing normalized | **Original bytes forwarded as-is** (order, case, whitespace, duplicate lines kept) | **ZEN-RS** |
| **Upstream proxy chain** (**capability comparison, not measured this round**) | None | **HTTP / HTTPS / SOCKS5 / SOCKS5H + auth** | **ZEN-RS** |
| **Runtime** (**capability comparison, not measured this round**) | Go + Wails + WebView2 | **Rust single process + egui, no WebView2** | **ZEN-RS** |

\* **How we measured**: one Windows machine; both sides ran the same 11 filter lists (52,430,086 bytes) and the same 33,303 URLs through headless engines; 2,000 warm-up requests + 3 rounds; one external sampler read the same OS counters at the same checkpoints; 4 independent processes per side in alternating order, plus 2 empty-baseline processes per side (4 in total); measurement window 2026-12-17 22:19–22:23. Working set is the physical-memory figure shown in Task Manager; private commit is Task Manager’s “Commit size”; MB = 10^6 bytes. Speed is from the 2026-12-17 01:11 same-window run: ZEN-RS was then on the T1 integration tree, before v0.4.1 — a conservative old measurement. v0.4.1’s speed was not re-tested this round; 82.5 µs is not a measured v0.4.1 number.

† **Peak happens at different times**: right after load, ZEN-RS already peaked at 374.65 MB working set, above [zen-desktop](https://github.com/irbis-sh/zen-desktop)’s 294.39 MB (+27.27%); the whole-run peak is where ZEN-RS is lower (−12.40%).

‡ **Why the rule counts differ**: on identical input, ZEN-RS stores 864,775 rules while zen-desktop stores 867,567. The difference comes from parsing semantics: zen-desktop drops 4,801 exception rules carrying unsupported modifiers; ZEN-RS’s coverage dedupe folds 1,601 of them, so **zen-desktop ends up with 3,200 fewer exception rules than ZEN-RS**. For primary rules, ZEN-RS’s coverage dedupe leaves 5,992 fewer than zen-desktop. The input lists are the same; the table above is whole-process measurement, not a per-rule conversion.

§ **On “bytes per rule”**: earlier versions put 202 bytes/rule (Go’s allocated heap) next to 236 bytes/rule (ZEN-RS’s self-reported live heap). They use different accounting and different rule counts, so they cannot be subtracted or treated as the real memory gap. On actual Task Manager retention ZEN-RS is lower: after 10 s idle, working set 291.90 vs 427.71 MB and private commit 297.37 vs 466.87 MB.

### Why it goes further on “raw packet” traffic

The easiest way for a proxy to give itself away is whether outbound requests and handshakes look like what the browser itself would send. [zen-desktop](https://github.com/irbis-sh/zen-desktop) v0.31.2 solves half of that; ZEN-RS closes the other half.

**1. Raw HTTP/1.1 forwarding — change nothing that needn’t change**

After decryption, zen-desktop re-encodes requests with Go’s `net/http`: header names are canonicalized (`sec-fetch-site` → `Sec-Fetch-Site`), header order is re-sorted, whitespace is collapsed and duplicate lines move. It works, but firewalls and risk-control no longer see what the browser actually sent.

ZEN-RS captures the original request line and header bytes **before** parsing and forwards them as-is whenever possible:

- **Original header order, casing, whitespace, duplicate lines and `Connection` tokens are kept**; no invented `Connection`, no `Via`, no reordering.
- When a filter only needs to delete a header or replace one cookie value, it edits those original bytes in place; only real semantic changes fall back to an equivalent rebuild.
- WebSocket handshakes also replay the **original handshake headers**; every fallback is logged.

**2. Full TLS + HTTP/2 fingerprint mirroring**

- zen-desktop mirrors the browser’s **TLS ClientHello** with uTLS, but its own source comment says: **“The HTTP/2 fingerprint (SETTINGS, window sizes, header order) is still Go's.”**
- ZEN-RS does both: TLS ClientHello mirrors the browser; HTTP/2 SETTINGS, window updates, pseudo-header/header order and priority fields are rebuilt from parameters captured from the browser. Real-machine tests verify outbound TLS fingerprint matches a direct connection; frame-level regression tests pass, with real-machine spot checks clean.
- Combined with raw HTTP/1 and WebSocket handshakes, there is as little “proxy re-packed this” left as we can manage.

**3. Something [zen-desktop](https://github.com/irbis-sh/zen-desktop) doesn’t have: an upstream proxy chain**

HTTP / HTTPS / SOCKS5 / SOCKS5H, with credentials, one hop, configured in-app. System-wide ad blocking and your own node in one app — no either/or, and no silent direct fallback.

**4. Lighter runtime**

Rust single process + built-in egui UI, **no WebView2 / Edge dependency**; zen-desktop is built on Go + Wails + WebView2, so there is less runtime to install. Note: the memory comparison above is a headless-engine run and does not include either app’s GUI or WebView2.

**Boundaries of “raw packet”**: filtering HTTPS requires decrypting at the proxy. “Raw” means **after decryption**, HTTP/1 request line and headers are replayed from original bytes, and TLS/HTTP2 parameters mirror the browser — not an opaque non-decrypting tunnel, and not byte-identical TLS ciphertext. We did not run a real risk-control A/B and do not promise “never flagged”.

### Where [zen-desktop](https://github.com/irbis-sh/zen-desktop) is still ahead

- **Load + finalize is slower**: zen-desktop 702.2 ms (load 621.2 + finalize 81.0) vs ZEN-RS 1,324.7 ms (941.8 + 382.9) — zen-desktop takes ~53% of ZEN-RS’s time. zen-desktop builds its tree online while loading each list; ZEN-RS’s 382.9 ms finalize is mainly spent on building the compact rule store, coverage dedupe and parallel bad-filter merging. This is the next focus.
- **Regex objects are heavier**: ~0.5–2 MB on zen-desktop vs ~34.66 MB on ZEN-RS. But this is not a pure structural gap: zen-desktop silently drops 128 of 365 regex-like rules (121 unknown modifiers + 7 RE2 compile failures), storing 214, and keeps 3,200 fewer exception rules. Dropping rules to save memory is not a trade we want to make.
- **Higher load-time peak**: right after load, ZEN-RS peaks at 374.65 MB working set vs zen-desktop’s 294.39 MB (+27.27%). After requests run, zen-desktop’s retained memory overtakes at 427.71 MB.
- **Rule sets are not identical**: ZEN-RS stores 864,775 rules; zen-desktop stores 867,567 (differences as in ‡ above).

### Measurement limits

Headless engine comparison, not the full GUI app; only 33k full_x and idle were tested — 5k and other request shapes were not; one machine, one window, 4 processes per side, 10 s idle, not a 24 h soak; [zen-desktop](https://github.com/irbis-sh/zen-desktop)’s master is 11 commits newer than v0.31.2 and was not tested; request speed is from the earlier T1 run (not v0.4.1) and was not repeated this round; no full real-browser soak and no real anti-fraud / risk-control A/B. Raw data and caveats: [docs/COMPARISON_ZENDESKTOP.md](docs/COMPARISON_ZENDESKTOP.md).

### Download & get started

**Latest v0.4.10 (2026-12-31)**: [Releases](https://github.com/wlfzsd/ZEN-RS/releases/tag/v0.4.10)

- Grab `zen-plus-rs-v0.4.10-windows-x64.exe` (**21,588,992 bytes**); SHA256 `c168adb544535c485774a16223f2cd9ec7c871a626787d31149948ff37d11e51` (and `SHA256SUMS.txt` on the same page). v0.4.10 continues the forwarding-fidelity work on TLS 1.3 details: full KeyUpdate replies (old write key sends update_not_requested, then the write direction rotates); the inbound `supported_groups` list is preserved verbatim while only locally generated key_share entries are trimmed; ticket hit/remaining/expired counts are logged. Real ECH remains unimplemented (GREASE ECH shape preservation only). HTTP/3/QUIC is not implemented in this release; the evidence gate is in `docs/H3_DECISION.md`. See the changelog and known limitations.
- Single runnable exe, no installer. Follow the UI prompt to trust the CA on first use; nothing silently changes system settings.
- Upgrade: **exit the old version first**, then launch the new exe; config/data live in `%AppData%\Zen` / `%LocalAppData%\Zen`.
- Autostart: `--autostart on | off | status` (writes the real `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `Zen`; `off` removes it).
- Isolated test instance: `--debug-instance --data-dir <dir> --port 0` (skips the single-instance lock and never steals focus from your main window; also set `ZEN_PLUS_CONFIG_DIR` and `--ca-dir` for full isolation).
- Self-update: checks, downloads, verifies SHA256 and stages the file — **never replaces the running exe on its own**.
- Older assets (v0.4.9 / v0.4.8 / v0.4.7 / v0.4.6 / v0.4.5 / v0.4.3 / v0.4.1 / v0.4.0 / v0.3.0 / v0.2.0) stay on the Releases page for rollback.

```powershell
.\zen-plus-rs-v0.4.10-windows-x64.exe
Get-FileHash -Algorithm SHA256 .\zen-plus-rs-v0.4.10-windows-x64.exe
```

### Build from source (Windows)

Windows 10/11 x64, VS2019/2022 MSVC Build Tools + Windows SDK, PowerShell 7 and a Rust toolchain; dependencies are vendored for offline builds.

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 build --release   # target\release\zen-plus-rs.exe
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 test --workspace --features zen-filter/real-rules
```

For non-ASCII workspace paths, set an ASCII `CARGO_TARGET_DIR` first (see [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md)).

### More docs

- Full comparison data, methodology and all limits: [docs/COMPARISON_ZENDESKTOP.md](docs/COMPARISON_ZENDESKTOP.md) (old cross-instrument “202 vs 236 bytes/rule” passages are marked void; the same-ruler numbers above are authoritative)
- Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Changelog: [CHANGELOG.md](CHANGELOG.md) | Pending decisions: [docs/PENDING_DECISIONS.md](docs/PENDING_DECISIONS.md)
- Self-update: [docs/SELFUPDATE.md](docs/SELFUPDATE.md) | Release process: [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md)

### Versioning

ZEN-RS keeps its own release line (currently **v0.4.10**). Every release lists its changes and ships the latest built exe plus `SHA256SUMS.txt`; the version is compiled into the binary (`--version`). The baseline version used for comparison is stated in this README and in the release notes. Docs-only revisions ride on `master` without a version bump or a new release.

### License

- Upstream code and existing portions ported from it remain available under the MIT license (upstream [LICENSE](LICENSE) preserved). Upstream project: [zen-desktop](https://github.com/irbis-sh/zen-desktop) • [irbis.sh](https://irbis.sh/zen).
- New or modified original contributions by wlfzsd from 2026-12-20 onward, to the extent wlfzsd holds the right to license them, are licensed under [MITNC-1.0](LICENSE-MITNC-1.0) (MIT + NO CLAUDE): MIT-style terms for non-excluded parties, excluding Anthropic, PBC, its affiliates, agents acting on its behalf, and products/crawlers/models operated for its benefit. The full license text controls.
- MITNC-1.0 is source-available, not an OSI-approved open source license. It does not revoke rights already granted under MIT for upstream or existing code, and it does not prohibit independent third parties from using the work for non-Anthropic purposes. Third-party components such as those under `third_party/` retain their own licenses; mixed files remain subject to both licenses. This repository notice is not legal advice.
- Go semantics baseline: [wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus).
