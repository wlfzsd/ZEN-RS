# status=active | date=2026-12-17 | verified_at=2026-12-17 23:30 | depends=Cargo.toml#sha256:d64f556b4c4e3440,README.md#sha256:7c0f876de9071977,CHANGELOG.md#sha256:a58e32b1871393ed | supersedes= | scope=ZEN-RS v0.3.0 architecture (b5e8464; crates, proxy pipeline, data flow)；v0.4.0 增补：i18n（zen-gui/src/i18n.rs、locales/）、selfupdate（zen-core/src/update.rs、zen-net/src/selfupdate.rs）、HEAD-abort（zen-net/src/proxy/）；v0.4.1 增补：托盘显示修复（zen-gui/src/tray_show.rs、app.rs/tray.rs）与 --debug-instance（zen-gui/src/main.rs）——总览正文未重写

# ZEN-RS 架构说明

ZEN-RS 是 [Zen](https://github.com/irbis-sh/zen-desktop)（Go + Wails + WebView2）的 Rust 重写版：
系统级代理广告拦截与隐私防护工具。整个应用是**单进程**：代理核心、规则引擎、过滤器同步与
egui 界面运行在同一个可执行文件里，不依赖 WebView2/Edge，也没有单独的守护进程或浏览器扩展。

本文是工程结构说明；与 zen-desktop 的实测对比、数字和口径见 [COMPARISON_ZENDESKTOP.md](COMPARISON_ZENDESKTOP.md)。

## 1. 数据流

```
浏览器 / 系统应用
      │  HTTP / HTTPS（系统代理或 PAC 指向本机）
      ▼
zen-net：监听器（HTTP 代理 / HTTPS CONNECT）
      │  ├─ 可选：TLS 解密（MITM，使用本机 CA；未安装 CA 时不解密，按隧道转发）
      │  ├─ 可选：出站上游代理（http / https / socks5 / socks5h，单跳、鉴权）
      │  ▼
zen-filter：过滤器装载（订阅 / 本地列表 / hosts / include / !#include）
      │  └─ 订阅缓存后台同步（条件请求 304 / HEAD 比对；运行中不热替换规则）
      ▼
zen-rules：规则解析、去重、冻结规则树、请求匹配与响应改写决策
      │  （block / allow / redirect / removeparam / header / csp / scriptlet / 注入）
      ▼
zen-net：转发上游、改写响应、注入元素隐藏 / 脚本 / CSP，回写客户端
      │
      └─ 统计与请求日志 → zen-gui（egui 界面）
```

界面只通过 `zen-gui::backend` 的抽象调用代理核心：真实运行走 `zen-net`，无网络依赖的界面测试走
`MockBackend`。这样 UI 渲染、设置页交互与规则页测试不需要启动真实代理或改动系统设置。

## 2. Crates 划分

依赖方向是单向的：`zen-core ← zen-rules ← zen-filter ← zen-net ← zen-gui`。

| Crate | 职责 | 关键模块 |
|---|---|---|
| `zen-core` | 基础层：配置模型与迁移、数据/配置路径、日志、统计、更新常量、规则树数据结构 | `config.rs`、`paths.rs`、`stats.rs`、`ruletree/` |
| `zen-rules` | 规则语法解析、去重、修饰符匹配、异常规则、正则兜底、正则编译复用、规则存储与索引 | `parse.rs`、`networkrules.rs`、`store.rs`、`dedup.rs`、`regex_intern.rs`、`modifier/`、`ruletree/` |
| `zen-filter` | 过滤器列表获取/缓存/解析、`!include`、请求/响应处理、响应改写（含非 UTF-8 响应字符集解码/重编码）、元素隐藏与脚本注入 | `list_store.rs`、`engine.rs`、`httprewrite.rs`、`charset.rs`、`injector.rs`、`scriptlets.rs` |
| `zen-net` | HTTP/HTTPS 代理、MITM 证书、TLS 与 HTTP/2 出站、上游代理（单跳）、上游探测、系统代理/PAC、自启、单实例、本地端点 | `proxy/`、`tls.rs`、`pac.rs`、`sysproxy.rs`、`single_instance.rs` |
| `zen-gui` | egui 桌面界面、设置页、规则页、过滤器页、请求日志卡片流、托盘、单实例与退出 | `app.rs`、`ui/`、`theme.rs`、`open_url.rs`、`tray.rs` |

## 3. 规则引擎

规则引擎是性能与正确性的核心，设计目标依次是：**判定语义与上游对齐 → 低分配 → 低内存 → 并发读安全**。

- **解析与规范化**：`zen-rules::parse` 把 adblock 语法解析成紧凑规则；修饰符统一存进共享区，
  每条规则只保留短索引（见 `crates/zen-rules/src/modifier/` 与 `rule.rs`）。
- **去重**：按规则身份键去重，并保留跨列表来源集合；`badfilter` 在装载阶段抵消对应规则。
  跨列表暂存区在灌入时跳过 `seen` 重构，并在去重索引用完后提前释放；发布可见性由
  `seen`/发布集测试守住（见 `crates/zen-rules/tests/publish_seen_semantics.rs`、
  `publish_seen_release_visibility.rs`）。
- **冻结树**：装载完成后规则树不再修改，查询只读、无锁；节点使用紧凑 arena 表示，
  避免 `Box` 指针与每节点分配。2026-12-16 起采用 V2 布局（节点 3×u32 偏移 + 尾哨兵，
  边 2B 偏移；对应 `crates/zen-core/src/ruletree/`），树的构建、去重和遍历在
  `crates/zen-core/src/ruletree/` 与 `crates/zen-rules/src/store.rs`。
- **匹配**：通用规则走分桶索引，域名/主机规则走主树；`$removeparam` 有参数反查索引；
  需要正则的规则有独立兜底路径；跨规则同正文的编译正则通过 `regex_intern.rs` 复用。
  请求侧候选在进入匹配前按动作前置条件剔除（`may_affect_request`），`$domain` 匹配走
  `Domain` 解析期记录的正/负项标志与借用比较（无逐次 `format!` 分配）。匹配过程尽量复用
  请求期临时缓冲，避免每条规则一次分配。
- **请求上下文**：`zen-rules::Request` 持有 URL、主机、请求方法、来源、资源类型等；
  规则修饰符只读该上下文，不重新解析 URL。

规则语义以官方 Go 实现为参照；对拍测试与差异说明见 `crates/zen-rules/tests/` 与
`docs/COMPARISON_ZENDESKTOP.md` 的 §6.2–§6.3（已对齐/未并入清单）。

## 4. 代理与网络层

- **入站**：`zen-net::proxy` 提供 HTTP 代理与 HTTPS CONNECT；支持明文、TLS 解密、WebSocket/隧道转发。
- **TLS**：本机 CA 在 `%LocalAppData%\Zen\ca` 下生成/复用；`tls.rs` 负责证书与 MITM；
  客户端侧按真实浏览器与官方实现的特征镜像 ClientHello（`proxy/tls_mimic.rs`）。
- **HTTP/2**：入站与出站都支持 h2；帧级设置、窗口、伪头顺序与常规头序按官方/浏览器基准做镜像
  （见 `crates/zen-net/src/proxy/h2_style.rs` 与 `h2` 相关模块）。
- **出站连接池**：按目标主机复用到上游/直连的连接，减少每条请求重新握手；出站 HTTP/2 与
  TLS 复用同一套池化路径。
- **上游代理**：支持 `http` / `https` / `socks5` / `socks5h` 的**单跳**上游与
  Basic/RFC1929 鉴权；不支持多跳代理链（Go 基线同样单跳）。失败显式报错，不静默直连。
- **系统集成**：系统代理/PAC 设置、自启动、单实例互斥、退出时恢复系统代理与证书；
  所有系统级改动在测试脚本中以快照+`finally` 还原并回读断言。
- **订阅同步**：启动时先加载本地缓存，后台按 `filter.filterUpdateIntervalHours` 条件请求；
  内容变化只写缓存，不重建运行中的引擎；下次启动（或手动“保存并重载”）加载新规则。

## 5. 界面

`zen-gui` 使用 egui/eframe，自绘界面，无 WebView。四个页签（主页/过滤器/规则/设置）与
官方信息架构对齐；主页是请求日志卡片流，设置页涵盖代理端口、上游、过滤更新、系统代理、
证书、主题与语言等。界面文案与布局在 `crates/zen-gui/src/i18n.rs`、`ui/` 与
`theme.rs` 中；与官方视觉/文案的对照记录属于发布前的内部验收材料，不在公开仓库内。

## 6. 配置与兼容

- 配置目录与 Go 版一致：`%AppData%\Zen\config.json`；数据目录 `%LocalAppData%\Zen`；
  可用 `ZEN_PLUS_CONFIG_DIR` / `ZEN_PLUS_DATA_DIR` 覆盖（环境变量名保持兼容）。
- `config.json` 与 Go 版逐键兼容，可直接沿用旧配置；迁移逻辑在 `zen-core/src/migrations.rs`
  （legacy 迁移包含 v0.26.1 空操作与 v0.27.0，对齐 Go/官方行为）。
- 命令行支持 `--start`、`--headless --port`、`--debug-instance`、`--quit`、`--version`、`--autostart on|off|status` 等；`--headless` 不修改系统代理；`--debug-instance` 归 GUI 模式并跳过单实例互斥（不唤醒/不激活已运行实例，可与其他实例并存；用于隔离调试，需配合独立 `--data-dir`）。

## 7. 验证与证据边界

- Rust 单元/集成测试覆盖规则解析与匹配、代理协议、过滤器、界面渲染与实例退出；
  本轮发布快照的测试计数见 README。
- 真实网络/长稳/验收证据来自内部测试记录，已把可公开的方法与数字汇总到
  [COMPARISON_ZENDESKTOP.md](COMPARISON_ZENDESKTOP.md)；原始日志与探针数据保存在项目交付包，
  不随公开仓库发布。
- **未验证边界**：Windows 之外的平台未支持；QUIC/ECH 未实现；87 万条规则、HTTPS 解密热态、
  真实浏览器整轮长测的 24 小时稳态仍未验证；受信脚本并集未启用、iframe 文档注入与
  Service Worker 导航暂缓、真实代理/浏览器端到端未在合并后复跑；这些限制在 README 与
  对比文档中逐条列出，不当作已通过。

## 8. 构建与仓库约定

- 构建统一走 `build.ps1`（必须的 MSVC 环境探测与 `CARGO_TARGET_DIR` 处理在其中）；
  详见 README 的“构建”一节。
- 规则/协议/内存相关的源码注释会标明依据与失效条件；公开仓库只保留源码、构建脚本、
  公开文档与对比数据，不包含内部验收日志、机器路径或个人配置。
