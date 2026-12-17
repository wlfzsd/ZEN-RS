<div align="center">

# ZEN-RS

**中文** | [English](#english)

</div>

---

## 中文

# ZEN-RS：比官方更快、更省，还更“原包”的系统级去广告代理

**一句话：ZEN-RS 是 [Zen 桌面版](https://github.com/irbis-sh/zen-desktop) 的 Rust 重写增强版。装上它，整台电脑的广告和追踪都能被过滤；它比官方最新版更快、整进程内存低约四成，而且把“让代理流量看起来像真实浏览器直连”做到更彻底——少留痕迹，少被风控盯上。**

> 官方参照：**Zen Desktop 最新发布版 v0.31.2**（Go + Wails + WebView2）。
> ZEN-RS 是原生 Rust 单进程桌面应用，自带界面（egui），不需要 WebView2 / Edge。
> 上游归属：[irbis-sh/zen-desktop](https://github.com/irbis-sh/zen-desktop)（MIT）。Go 语义基线：[wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus) v3.2.3。

### 一眼看懂

- **你是谁**：官方 Zen 桌面版的 Rust 重写增强版，系统级去广告 / 防跟踪代理。
- **你能干什么**：接管全系统代理，浏览器和其他应用的广告、追踪器、跟踪参数、恶意域名都能拦；HTTPS 能解密过滤；支持脚本注入与响应改写；还能把流量接到你自己的上游代理上。
- **凭什么比官方强**：同台实测**快 20%**、整进程内存**低 37%–42%**；**TLS + HTTP/2 全层指纹还原**（官方只做 TLS 首包）；**HTTP/1 请求原字节直通**（官方会重新编码）；**上游代理链**（官方没有）；原生 Rust 不依赖 WebView2。

### 和官方最新版同台对比

| 对比项 | 官方 Zen Desktop v0.31.2 | ZEN-RS v0.4.1 | 谁赢 |
|---|---:|---:|---|
| **请求匹配速度** | 103.8 µs | **82.5 µs** | **ZEN-RS 快 20%**，吞吐约 **1.26 倍** |
| **整进程内存（工作集）** | 406 MiB | **254 MiB** | **ZEN-RS 低 37%** |
| **私有内存** | 443 MiB | **258 MiB** | **ZEN-RS 低 42%** |
| **每条规则的引擎数据** | **约 202 字节*** | 约 236 字节（32 字节布局优化后） | 这一项官方略低* |
| **冷启动（装载 + 收尾）** | **约 0.73 秒** | 约 1.75 秒 | 这一项官方更快 |
| **TLS 指纹** | 只模仿 TLS 首包（ClientHello） | **TLS 首包 + HTTP/2 全层镜像** | **ZEN-RS** |
| **HTTP/1 请求“原包”** | Go 重新编码：头顺序会重排、大小写被规范、空格丢失 | **原字节动态直通**：头顺序、大小写、空格、重复行都不动 | **ZEN-RS** |
| **上游代理链** | 没有 | **HTTP / HTTPS / SOCKS5 / SOCKS5H + 账号密码** | **ZEN-RS** |
| **运行形态** | Go + Wails + WebView2 | **Rust 单进程 + egui，无 WebView2** | **ZEN-RS** |

\* 两条“每条规则字节”的统计口径不同：官方是 Go 运行时堆统计（`heap_alloc`），ZEN-RS 是引擎内部活堆统计（live heap）；但这一项确实是官方更小，我们还在优化，不吹成“样样都省”。

**实测口径**：同一台 Windows 电脑、同一份 13 个过滤列表（864,775 条规则）、同一批 33,303 条真实网址、同一组请求头，同窗口交替实测（官方 → ZEN-RS → ZEN-RS → 官方）。官方参照是其最新发布版 v0.31.2。数值会随机器的负载浮动，结论看相对差距；**我们没拿旧版本、别的窗口或不同语料拼数字**。官方完整界面没有在测试机启动，以上是引擎进程的同窗口对照。

### 🎯 我能帮你干什么

- **全系统去广告，不是只清浏览器**：开启系统代理后，浏览器、桌面应用、下载器里走代理的请求都会经过过滤引擎；广告、跟踪脚本、统计像素、恶意域名都拦。
- **规则能做的都能做**：支持 ABP / uBlock / AdGuard 系规则：网络拦截、例外白名单、脚本注入、响应改写、去掉跟踪参数、清理 Cookie 等；订阅列表后台自动更新，不打断你正在用的连接。
- **HTTPS 也能过滤**：用自签或共享 CA 做中间人解密；**不会静默装证书**，首次由你确认。HTTP/2 也在支持范围内。
- **你的出口还能再套一层**：内置上游代理（HTTP / HTTPS / SOCKS5 / SOCKS5H + 鉴权），可以接自己的 Clash、sing-box 或机场节点；该走上游就走上游，不会悄悄退回直连。
- **日常好用**：12 种界面语言、请求日志、过滤器 / 规则 / 设置页；系统托盘点一下回到窗口；开机自启（写真实注册表项，可一键撤销）；单实例；内置更新检查与下载（校验后暂存，不偷偷替换运行中的程序）。
- **调试不打扰你**：`--debug-instance` 可以另开隔离测试实例，不抢正在运行的主程序焦点。

### 🛡️ 我比官方“高级”在哪：把“原包”还给流量

代理最容易露馅的地方，不是能不能联网，而是**出站请求和握手像不像浏览器自己发的**。官方 v0.31.2 只补了一半，我们把另一半补上了。

**1. HTTP/1.1 原始请求“原包直通”——能不改就不改，能不动就不动**

官方 Go 版在解密后会用 `net/http` **重新编码**请求：头名规范大小写（`sec-fetch-site` → `Sec-Fetch-Site`）、头顺序重新排序、多余空格被吃掉、重复行的位置也变了。功能上没问题，但防火墙和风控看到的就不再是浏览器原样发出的请求。

ZEN-RS 在解析之前先抓住浏览器发出的原始请求行和请求头，能原样就原样发出去：

- **头顺序、大小写、空格、重复行、`Connection` 写法全部保留**；不擅自补 `Connection`，不乱加 `Via`，不重排头。
- 过滤器要动的只有“删几个头、改一个 Cookie 值”时，**直接在这些原始字节上改**；只有真要改主机名、加新头等语义变化时，才回退到等价重建。
- WebSocket 握手同样优先**重放原始握手头**，不是重新写一遍。
- 每次回退都有日志可查，不静默降级。

一句话：**浏览器发出去什么样，ZEN-RS 就尽量让它什么样。**

**2. TLS + HTTP/2 全层指纹还原——不是“第一包像”，是全程都像**

- 官方用 uTLS 模仿浏览器的 **TLS 首包（ClientHello）**；但官方源码自己写着：**“HTTP/2 的指纹（SETTINGS、窗口大小、头顺序）仍然是 Go 的。”**（`internal/proxy/clienthello.go:22-28`）——加密握手像了，HTTP/2 明文还是 Go 标准库的样子。
- ZEN-RS 两头都做：TLS 首包模仿浏览器；HTTP/2 的设置项、窗口、伪头与普通头顺序、优先级字段都按浏览器抓到的参数重建。真机验证过出站 TLS 指纹与直连一致；HTTP/2 帧级回归测试通过、真机单点复测无异常。
- 再叠加 HTTP/1 原包直通和 WebSocket 原握手，**从握手到请求头都尽量少留下“代理重打包”的痕迹**——这才是降低被防火墙/风控识别、降低封号风险的底气。

**3. 官方没有的：上游代理链**

HTTP / HTTPS / SOCKS5 / SOCKS5H，支持账号密码，单跳，应用内直接设置。过滤和代理出口可以合成一个软件：系统级去广告 + 你自己的节点，不用二选一，也不会“悄悄直连”。

**4. 界面和运行形态更轻**

Rust 单进程 + 自带界面（egui），**不依赖 WebView2 / Edge**；官方是 Go + Wails + WebView2。这也是整进程内存更低、启动依赖更少的原因之一。

**“原包”的边界，说清楚**：HTTPS 要过滤就必须在代理处解密；“原包”指**解密之后** HTTP/1 请求行与请求头按原字节重放、TLS/HTTP2 指纹按浏览器参数还原，不是不解密的纯隧道，也不等于 TLS 密文一模一样。我们也没有做真实风控对照实验，不会承诺“永不被识别”；能承诺的是：能不动的地方绝不动，该还原的参数都还原。

### ⚖️ 实话实说：还没赢的地方

- **规则数据本身每条约 236 字节，官方 Go 运行时口径约 202 字节**——这一项官方更小（口径不完全相同），我们还在优化；但你在任务管理器里看到的整进程内存，我们低约四成。
- **冷启动装载 + 收尾约 1.75 秒，官方约 0.73 秒**——这一项官方更快，是下一步重点；日常的请求处理我们是更快的。
- **实装规则 864,775 条，官方 867,567 条**，少 2,792 条；拦截和改写判定几乎一致（官方拦的我们都拦，多拦 1 条、多改写 2 条）。
- 官方 `master` 已比 v0.31.2 新 11 个提交，没纳入这次对比；官方完整 GUI、真实浏览器整轮长测、真实风控 A/B 都没做——所有原始数据和口径都在 [docs/COMPARISON_OFFICIAL.md](docs/COMPARISON_OFFICIAL.md)，不藏。

### 🚀 下载和开始用

**最新版 v0.4.1（2026-12-17）**：[Releases](https://github.com/wlfzsd/ZEN-RS/releases)

- 下载 `zen-plus-rs-v0.4.1-windows-x64.exe`（**21,413,376 字节**）；SHA256：`9e5c1ac2d0328b9b87f4f70ea1d28f3e07edf71b8a16c1551aa132d0c6729e41`（`SHA256SUMS.txt` 同页）。
- 直接运行，首次按界面提示信任 CA；无安装器，不静默改系统设置。
- 升级：**先退出旧版**，再打开新 exe；配置与数据沿用 `%AppData%\Zen`、`%LocalAppData%\Zen`。
- 开机自启：`--autostart on | off | status`（写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 的 `Zen` 值，`off` 撤销）。
- 想同时开调试实例：`--debug-instance --data-dir <独立目录> --port 0`（跳过单实例互斥，不抢主程序焦点；配置/CA 请另配 `ZEN_PLUS_CONFIG_DIR` 与 `--ca-dir`）。
- 自更新：内置检查 + 下载 + SHA256 校验 + 暂存，**不自动替换**正在运行的 exe；是否替换由你决定。
- 旧版本（v0.4.0 / v0.3.0 / v0.2.0）资产保留在 Releases 页面供回退。

```powershell
# 运行
.\zen-plus-rs-v0.4.1-windows-x64.exe

# 校验下载（应显示同一 SHA256）
Get-FileHash -Algorithm SHA256 .\zen-plus-rs-v0.4.1-windows-x64.exe
```

### 自己编译（Windows）

需要：Windows 10/11 x64、VS2019/2022 MSVC Build Tools + Windows SDK、PowerShell 7、Rust 工具链。依赖已自带，默认可离线构建。

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 build --release   # 产物：target\release\zen-plus-rs.exe
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 test --workspace --features zen-filter/real-rules
```

工作区路径含中文时，按 [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md) 设置纯英文的 `CARGO_TARGET_DIR` 再构建。

### 更多文档

- 完整对比数据、方法与所有限制：[docs/COMPARISON_OFFICIAL.md](docs/COMPARISON_OFFICIAL.md)
- 架构：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)｜更新记录：[CHANGELOG.md](CHANGELOG.md)｜待定取舍：[docs/PENDING_DECISIONS.md](docs/PENDING_DECISIONS.md)
- 自更新说明：[docs/SELFUPDATE.md](docs/SELFUPDATE.md)｜发布流程：[docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md)

### 版本策略

ZEN-RS 使用自己的版本线（当前 **v0.4.1**），每个版本都在 Release 中写明更新内容，并同时上传最新成品 exe 与 `SHA256SUMS.txt`；版本号由构建写入程序（`--version` 可查）。上游参照版本写在本 README 与发布说明里。

### License

MIT（保留上游 [LICENSE](LICENSE)）。上游项目：[irbis-sh/zen-desktop](https://github.com/irbis-sh/zen-desktop) • [irbis.sh](https://irbis.sh/zen)；Go 语义基线：[wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus)。

---

<a id="english"></a>

## English

# ZEN-RS: faster, leaner, and far more “raw-packet” than the official latest release

**In one sentence: ZEN-RS is a Rust rewrite of [Zen Desktop](https://github.com/irbis-sh/zen-desktop). It filters ads and trackers system-wide, is faster than the latest official release, uses ~40% less process memory, and goes further in making proxied traffic look like a real browser’s own traffic — fewer traces, fewer reasons for risk-control to single you out.**

> Official reference: **Zen Desktop latest release v0.31.2** (Go + Wails + WebView2).
> ZEN-RS is a native single-process Rust desktop app with its own egui UI — no WebView2 / Edge needed.
> Upstream: [irbis-sh/zen-desktop](https://github.com/irbis-sh/zen-desktop) (MIT). Go semantics baseline: [wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus) v3.2.3.

### The 10-second version

- **Who we are**: a Rust rewrite and enhancement of official Zen Desktop — a system-wide ad-blocking / anti-tracking proxy.
- **What it does**: takes over the system proxy, blocks ads, trackers, tracking parameters and malicious domains for browsers *and* other apps; decrypts and filters HTTPS; injects scripts and rewrites responses; can chain to your own upstream proxy.
- **Why it beats official**: **20% faster** request matching and **37–42% lower process memory** in same-window tests; **full TLS + HTTP/2 fingerprint mirroring** (official only mirrors the first TLS packet); **raw HTTP/1 request forwarding** (official re-encodes); **built-in upstream proxy chain** (official has none); native Rust, no WebView2.

### ZEN-RS vs the latest official release

| What | Official Zen Desktop v0.31.2 | ZEN-RS v0.4.1 | Winner |
|---|---:|---:|---|
| **Request match speed** | 103.8 µs | **82.5 µs** | **ZEN-RS, 20% faster**; ~**1.26×** throughput |
| **Process memory (working set)** | 406 MiB | **254 MiB** | **ZEN-RS, 37% lower** |
| **Private memory** | 443 MiB | **258 MiB** | **ZEN-RS, 42% lower** |
| **Per-rule engine data** | **~202 bytes*** | ~236 bytes (after 32-byte layout) | Official is lower here* |
| **Cold start (load + finalize)** | **~0.73 s** | ~1.75 s | Official is faster here |
| **TLS fingerprint** | First TLS packet (ClientHello) only | **TLS + full HTTP/2 fingerprint mirroring** | **ZEN-RS** |
| **HTTP/1 “raw packet”** | Re-encoded by Go: header order/casing/spacing normalized | **Original bytes forwarded as-is** (order, case, whitespace, duplicate lines kept) | **ZEN-RS** |
| **Upstream proxy chain** | None | **HTTP / HTTPS / SOCKS5 / SOCKS5H + auth** | **ZEN-RS** |
| **Runtime** | Go + Wails + WebView2 | **Rust single process + egui, no WebView2** | **ZEN-RS** |

\* The two per-rule numbers use different accounting (official: Go runtime `heap_alloc`; ZEN-RS: engine live heap). On this one, official really is smaller; we are still working on it and won’t pretend otherwise.

**How we measured**: one Windows machine, the same 13 filter lists (864,775 rules), the same 33,303 real URLs and the same headers, in a same-window ABBA run (official → ZEN-RS → ZEN-RS → official) against the latest official release v0.31.2. Numbers move with machine load — look at the gaps, not absolute constants. The official full GUI was not launched on the test box; this is an engine-process comparison. We did not mix versions, windows or corpora.

### 🎯 What it does for you

- **System-wide blocking, not just a browser extension**: once the system proxy is on, browsers, desktop apps and downloaders are all filtered — ads, trackers, analytics pixels, malicious domains.
- **Full rule power**: ABP / uBlock / AdGuard-style rules — blocking, allowlists, script injection, response rewriting, tracking-parameter stripping, cookie cleanup; filter subscriptions refresh in the background without cutting live connections.
- **HTTPS filtering**: local or shared CA for MITM decryption; **never silently installs a root certificate**. HTTP/2 is supported.
- **Your own egress on top**: built-in upstream proxy (HTTP / HTTPS / SOCKS5 / SOCKS5H + credentials) for your Clash / sing-box / airport node; no silent fallback to direct.
- **Nice to live with**: 12 UI languages, request log, filters/rules/settings pages, tray click restores the window, autostart (real registry value, reversible), single instance, built-in update check + verified download (staged, never silently replaces the running exe).
- **Debug without disturbing**: `--debug-instance` launches an isolated test instance that never steals focus from your running main app.

### 🛡️ Where we go beyond official: giving “raw packets” back to your traffic

The easiest way for a proxy to give itself away is not whether traffic flows — it is whether outbound requests and handshakes look like what the browser itself would send. Official v0.31.2 solves half of that; we close the other half.

**1. Raw HTTP/1.1 forwarding — change nothing that needn’t change**

After decryption, official Go re-encodes requests with `net/http`: header names are canonicalized (`sec-fetch-site` → `Sec-Fetch-Site`), header order is re-sorted, whitespace is collapsed, duplicate lines move. It works, but firewalls and risk-control no longer see what the browser actually sent.

ZEN-RS captures the original request line and header bytes **before** parsing and forwards them as-is whenever possible:

- **Original header order, casing, whitespace, duplicate lines and `Connection` tokens are kept**; no invented `Connection`, no `Via`, no reordering.
- When a filter only needs to delete a header or replace one cookie value, it edits those original bytes in place. Only real semantic changes (new host, added headers, etc.) fall back to an equivalent rebuild.
- WebSocket handshakes also replay the **original handshake headers** where possible instead of re-serialising them.
- Every fallback is logged — no silent downgrade.

In short: **whatever the browser sent is what ZEN-RS tries to send onward.**

**2. Full TLS + HTTP/2 fingerprint mirroring — not just “the first packet looks right”**

- Official mirrors the browser’s **TLS ClientHello** with uTLS, but its own source comment says: **“The HTTP/2 fingerprint (SETTINGS, window sizes, header order) is still Go's.”** (`internal/proxy/clienthello.go:22-28`).
- ZEN-RS does both: TLS ClientHello mirrors the browser; HTTP/2 SETTINGS, window updates, pseudo-header/header order and priority fields are rebuilt from parameters captured from the browser. Real-machine tests verify outbound TLS fingerprint matches a direct connection; frame-level regression tests pass, with real-machine spot checks clean.
- Combined with raw HTTP/1 and WebSocket handshakes, there is as little “proxy re-packed this” left as we can manage — that is the basis for lowering the chance of being flagged by firewalls / risk-control, and the ban risk that comes with it.

**3. Something official doesn’t have: an upstream proxy chain**

HTTP / HTTPS / SOCKS5 / SOCKS5H, with credentials, one hop, configured in-app. System-wide ad blocking and your own node in one app — no either/or, and no silent direct fallback.

**4. Lighter runtime**

Rust single process + built-in egui UI, **no WebView2 / Edge dependency**; official is Go + Wails + WebView2. Part of why process memory is lower and there is less runtime to install.

**Boundaries of “raw packet”**: filtering HTTPS requires decrypting at the proxy. “Raw” means **after decryption**, HTTP/1 request line and headers are replayed from original bytes, and TLS/HTTP2 parameters mirror the browser — not an opaque non-decrypting tunnel, and not byte-identical TLS ciphertext. We also did not run a real risk-control A/B and do not promise “never flagged”; what we promise is: don’t touch what needn’t be touched, and mirror every parameter that should be mirrored.

### ⚖️ Straight talk: where we are not winning yet

- **Per-rule engine data is ~236 bytes vs official’s ~202 bytes** (different accounting) — official is smaller on this one; we are still optimising. But the process memory you see in Task Manager is ~40% lower on our side.
- **Cold start (load + finalize) is ~1.75 s vs official ~0.73 s** — official is faster here; this is our next focus. Steady-state request processing is where we are faster.
- **Stored rules: 864,775 vs official 867,567** — 2,792 fewer; blocking/rewriting decisions are nearly identical (we block 1 more and rewrite 2 more).
- Official `master` is 11 commits newer than v0.31.2 and not covered here; no full official GUI comparison, no full real-browser soak, no real risk-control A/B. All raw data and caveats: [docs/COMPARISON_OFFICIAL.md](docs/COMPARISON_OFFICIAL.md).

### 🚀 Download & get started

**Latest v0.4.1 (2026-12-17)**: [Releases](https://github.com/wlfzsd/ZEN-RS/releases)

- Grab `zen-plus-rs-v0.4.1-windows-x64.exe` (**21,413,376 bytes**); SHA256 `9e5c1ac2d0328b9b87f4f70ea1d28f3e07edf71b8a16c1551aa132d0c6729e41` (and `SHA256SUMS.txt` on the same page).
- Single runnable exe, no installer. Follow the UI prompt to trust the CA on first use; nothing silently changes system settings.
- Upgrade: **exit the old version first**, then launch the new exe; config/data live in `%AppData%\Zen` / `%LocalAppData%\Zen`.
- Autostart: `--autostart on | off | status` (writes the real `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `Zen`; `off` removes it).
- Isolated test instance: `--debug-instance --data-dir <dir> --port 0` (skips the single-instance lock and never raises your main window; also set `ZEN_PLUS_CONFIG_DIR` and `--ca-dir` for full isolation).
- Self-update: checks, downloads, verifies SHA256 and stages the file — **never replaces the running exe on its own**.
- Older assets (v0.4.0 / v0.3.0 / v0.2.0) stay on the Releases page for rollback.

```powershell
.\zen-plus-rs-v0.4.1-windows-x64.exe
Get-FileHash -Algorithm SHA256 .\zen-plus-rs-v0.4.1-windows-x64.exe
```

### Build from source (Windows)

Windows 10/11 x64, VS2019/2022 MSVC Build Tools + Windows SDK, PowerShell 7 and a Rust toolchain; dependencies are vendored for offline builds.

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 build --release   # target\release\zen-plus-rs.exe
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 test --workspace --features zen-filter/real-rules
```

For non-ASCII workspace paths, set an ASCII `CARGO_TARGET_DIR` first (see [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md)).

### More docs

- Full comparison data, methodology and all limits: [docs/COMPARISON_OFFICIAL.md](docs/COMPARISON_OFFICIAL.md)
- Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Changelog: [CHANGELOG.md](CHANGELOG.md) | Pending decisions: [docs/PENDING_DECISIONS.md](docs/PENDING_DECISIONS.md)
- Self-update: [docs/SELFUPDATE.md](docs/SELFUPDATE.md) | Release process: [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md)

### Versioning

ZEN-RS keeps its own release line (currently **v0.4.1**). Every release lists its changes and ships the latest built exe plus `SHA256SUMS.txt`; the version is compiled into the binary (`--version`). The official baseline used for comparison is stated in this README and in the release notes.

### License

MIT (upstream [LICENSE](LICENSE) preserved). Upstream project: [irbis-sh/zen-desktop](https://github.com/irbis-sh/zen-desktop) • [irbis.sh](https://irbis.sh/zen); Go semantics baseline: [wlfzsd/zen-plus](https://github.com/wlfzsd/zen-plus).
