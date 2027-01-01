# status=active | date=2027-01-01 | verified_at=2027-01-01 19:35 | depends=Cargo.toml#sha256:5f8bde4799ffe05a | supersedes= | scope=ZEN-RS 版本更新日志（v0.2.0 起，最新发布 v0.4.11；发布流程见 docs/RELEASE_PROCESS.md）

# 更新日志（CHANGELOG）

本文件记录 ZEN-RS 的版本更新。版本号三处一致：`Cargo.toml`（`[workspace.package] version`）↔ git tag `vX.Y.Z` ↔ GitHub Release tag；**每次发布 GitHub 必须同时上传该版本最新成品 exe 与 `SHA256SUMS.txt`**，具体步骤见 [`docs/RELEASE_PROCESS.md`](docs/RELEASE_PROCESS.md)。实测数字与口径详见 [`README.md`](README.md) 与 [`docs/COMPARISON_ZENDESKTOP.md`](docs/COMPARISON_ZENDESKTOP.md)。

## v0.4.11 — 2027-01-01

相对 **v0.4.10**（`52067b4`）的补丁更新：修复 Nstbrowser 自带旧版 Chromium 经代理访问 `app.nstbrowser.io` 时的 TLS 握手失败，真实补齐旧草案混合组 `0x6399`，不裁剪指纹广告、不降级。

### 修复与改进

- **`0x6399`（X25519+KyberV302 草案）真实密钥共享与 HRR 重试（`crates/zen-net/src/proxy/tls_mimic.rs`）**：v0.4.10 为保真原样广告入站 `supported_groups`，但只能计算 X25519、`0x11ec`（ML-KEM768）、P-256、P-384；旧版 Nstbrowser 广告 `0x6399` 后源站 Cloudflare 以 HelloRetryRequest 点名该组，旧实现报“镜像握手未覆盖”并三次失败为 TLS_FAILED。本版按该草案线格式真实生成并协商：客户端共享 = X25519 公钥 32B‖Kyber 公钥 1184B = 1216B；服务端共享 = X25519 公钥 32B‖Kyber 密文 1088B = 1120B；共享密钥由两段各 32B 拼接共 64B：X25519 的共享结果在前、Kyber 的共享结果在后（与 `0x11ec` 的 ML-KEM 在前顺序不同）。错长度或低阶 X25519 显式返回加密错误，不静默接受。
- **保留升级特性、不靠降级绕过**：`supported_groups` 广告仍逐字节原样保留；`group_is_computable` 纳入 `0x6399`，`trim_groups` 只裁本端要生成密钥共享的候选；空候选回退改为在原始广告列表内选可计算真实组；不存在失败后裁剪组列表重拨或回退旧版的降级分支。
- **可观测性**：收到 HelloRetryRequest 时记录要求的新组；源站选定密钥共享组后记录选定组及是否经 HRR，主机名/端口保留。
- **随仓供应源**：`third_party/safe_pqc_kyber-0.6.3` 来自 crates.io 的 `safe_pqc_kyber 0.6.3`（checksum `108c4ad7fe882cbb078ff40de415658e9d827f636e4fb17e7d5a97503a9aceaf`，MIT/Apache-2.0，纯 Rust reference，无构建脚本），用于计算草案 KyberV302；依赖 `rand_core 0.6.4` 仅作随机数接口。该库不是 FIPS 203 ML-KEM，仅服务旧草案 `0x6399`，不影响既有 `0x11ec` 路径。
- **版本**：`Cargo.toml` `[workspace.package] version` 0.4.10 → **0.4.11**，`Cargo.lock` 5 个 `zen-*` 包同步；`--version` → `zen-plus-rs 0.4.11`。

### 验证摘要

- `tls_mimic`：脚本显示 42 passed / 0 failed，其中默认离线真跑 41 项（既有 36＋新增 5），另 1 项为环境变量门控的联网用例，默认提前返回仍计 passed；联网项另设环境变量用抓取的 Chrome 模板实跑三例成功。新增覆盖草案共享线格式/顺序独立交叉验证、畸形长度/低阶点拒绝、空共享回退、完整 mock HRR+PSK 恢复握手。
- **真实源站**：三个抓取模板同轮对 `app.nstbrowser.io:443` 生产握手，TLS 1.3 ALPN h2 成功；旧组例仍由源站选 `0x11ec`；HRR 例先被要求 `0x6399` 再选定 `0x6399 after_hrr=true`；内联直接例选定 `0x6399 after_hrr=false`。另派生子集模板重试轮三例均读到真实源站 HTTP/1.1 200；该轮之前有一轮 HRR 例握手成功但读响应超时，外网路径存在间歇超时，不宣称零超时。
- **代理端到端**：独立 rustls 源站三轮均 HTTP 200、TLS 1.3，恢复两轮与 HRR 重绑两轮成功，坏记录 MAC=0、无全文回退。
- **全量 `zen-net --lib`**：347 passed / 1 failed / 2 ignored；唯一失败 `app::reload_tests::start_after_stop_reuses_engine_when_inputs_unchanged` 为未改动 `app.rs` 的既有基线失败（v0.4.9 已复现并记录于 v0.4.10），不是本版新增；不宣称全量全绿。
- **30 分钟隔离长稳**（3,144 条规则、直连、每 2 秒一请求、900/900 成功）：私有提交 15.42→24.03 MB（增量 +8.605 MB），超过装置 8 MB 严格阈值 0.605 MB（`priv_pass=false`，未过项如实保留）；但前半小时斜率 +20.74 MB/h、后半 −2.94 MB/h、峰值后 −5.34 MB/h，句柄 201→210 非单调、线程 8→7，`EmptyWorkingSet` 后工作集下降 98.79% 而私有提交零回落，无持续线性泄漏证据。按用户 2027-01-01 口径（正常对象随功能占用增长不必管，除非泄漏）不因绝对占用阻断，也不改阈值、不把严格阈值写成通过。

### 已知限制

- 上述长稳严格绝对增量阈值未过；结论仅限本 30 分钟轻载窗，不外推到 24 小时、真实 87 万规则全量或高并发。
- 真机路径有间歇超时失败轮次，详见独立复验报告 `E:\zen-rs\reports\leaf\STRESS_VERIFY_v0.4.11_20270101.md`；成功样本不冒充零失败。
- live 测试的环境变量门控默认空过、h2 时跳过应用层 HTTP 断言属测试代码缺口，本轮用 h1 派生模板另行补证，未在复验阶段自改源码；真实 ECH 与 HTTP/3/QUIC 仍不在本版范围。

## v0.4.10 — 2026-12-31

相对 **v0.4.9**（`ae1c24a`，含纯文档的压测规范提交）的补丁更新：按「转发保真」目标验证并优化上一版列出的重要项——KeyUpdate 写方向、`supported_groups` 广告保真、票据命中可观测性；补齐独立 TLS 源站强制 HRR 互通证据；HTTP/3/QUIC 本版不实现，落盘真实场景与真实性验证门槛。

### 修复与改进

- **TLS 1.3 KeyUpdate 双向完整处理（`crates/zen-net/src/proxy/tls_mimic.rs`）**：v0.4.9 收到 KeyUpdate 只轮换读密钥，不应答 `update_requested`、不轮换写方向，源站在密钥更新后无法解密后续请求。现在按 RFC 8446 §4.6.3：每条 KeyUpdate 都用 `traffic upd` 推进接收流量密钥并重建读解密器；`request_update=1` 时在下一批应用数据前用**旧写密钥**回一条 `KeyUpdate(update_not_requested)`，随后才推进写流量密钥、替换写加密器并保证已排队记录先发；`request_update=0` 只推进读方向；非 TLS1.3 收到 KeyUpdate、长度非 1、`request_update` 非 0/1 一律协议错误；同一批多条请求只回一条，已排队写入保留。新增日志 `已应答源站 KeyUpdate：旧写密钥回 update_not_requested 并轮换写密钥`。
- **`supported_groups` 广告逐字节保留（`tls_mimic.rs`）**：v0.4.9 的 `trim_groups` 会把出站 ClientHello 的 `supported_groups` 扩展改写成仅本端可生成的组，删掉 P-521、FFDHE 及未知组，造成入站有而代理丢失。现在入站原始 groups 顺序与 `supported_groups` 扩展载荷完全不动；仅裁剪本端要生成 `key_share` 的候选清单（X25519、混合组 `0x11ec`、P-256、P-384、GREASE），全不可生成时仍只在原始列表内选可生成真实组，没有可生成组仍报 Unsupported。HRR 请求组改用同一可计算集合校验（不再只认三条曲线）。
- **票据缓存命中可观测（`tls_mimic.rs`）**：`take_cached_ticket_detailed` 统计取出后剩余票据数与清理掉的过期票据数；恢复尝试前记录命中/无可用项及 `remaining`、`expired_removed`，失败/成功/放弃日志继续保留主机名与端口。缓存行为（每 host 最多 4 张、LIFO、单次使用、取出即删、失败不归还、仅 TLS1.3）未改变。
- **HTTP/3 / QUIC 决策（`docs/H3_DECISION.md`）**：本版不实现拦截、转发或指纹模拟；写明当前仅 TCP/TLS 中间人与 h2/http1.1 路径，以及真实场景流量证据、认证边界、独立真实性基线、隔离落地四项立项门槛。用户 2026-12-31 指出 H3 使用场景不清楚、需要真实性验证。
- **项目规范**：根 `AGENTS.md` 刷新版本依赖与 `verified_at`，补充 H3 门槛指针、KeyUpdate 双向红线、`supported_groups` 原样保留红线；版本号铁律不变（末段整数 +1，即 +0.0.1）。
- **版本**：`Cargo.toml` `[workspace.package] version` 0.4.9 → **0.4.10**，`Cargo.lock` 5 个 `zen-*` 包同步；`--version` → `zen-plus-rs 0.4.10`。

### 验证摘要

- `tls_mimic` 单元测试：**36 passed / 0 failed**（`build.ps1 test -p zen-net --lib tls_mimic`，日志 `test_tls_mimic_v0410_b.log`）；新增 5 项：supported_groups 原样保留与 key_share 生成裁剪、KeyUpdate 双请求应答且旧写密钥加密/两方向各自轮换、SHA-384 无请求只轮换读方向、非法 `request_update` 报错且密钥不动、票据取出统计/过期清理/空键回收。旧的 31 项（含 HRR 完整成功路径、独立 binder 预言机）全部仍过。
- 全量 `zen-net --lib`：**341 passed / 0 failed / 2 ignored / 1 filtered out**；唯一 filtered 为既有基线失败 `app::reload_tests::start_after_stop_reuses_engine_when_inputs_unchanged`（未改 `app.rs`），2 ignored 为真实根库/注册表手动用例。
- **独立 rustls 源站真实互通**（新增示例 `crates/zen-net/examples/fidelity_origin.rs`；候选代理隔离运行，进程级只信任源站临时 CA；Python 探针经代理沙箱 CA 入站；四模式各 3 轮）：`normal`、`hrr`、`keyupdate`、`hrr-keyupdate` 全部 **12/12 请求 HTTP 200/OK**；每个模式源站日志均为首连 `FullWithHelloRetryRequest`、后两连 `Resumed`（rustls 0.23.49 ring 默认先 P-384，本机正常模式也实际触发 HRR）；四模式共 **8 次恢复连接全部在 HRR 后同连接重算 PSK binder 成功**（每模式 `resume_success=2`、`hrr_rebind=2`）；`keyupdate` 与 `hrr-keyupdate` 共 6 条连接各 `updates=2 resp=OK`，每模式 `keyupdate_reply=6`（每连接 2 次应答，两模式合计 12 次）；所有模式 `bad_record_mac=0`、`error_lines=0`、`declined=0`、`full_fallback=0`、`early_data_accept=0`、`end_of_early_data=0`。
- 构建与冒烟：隔离 target `E:\zen-rs\zen-target-release-v0.4.10`，`build.ps1 build --release` EXIT=0；产物 **21,588,992 字节**，SHA256 `c168adb544535c485774a16223f2cd9ec7c871a626787d31149948ff37d11e51`；`--version` → `zen-plus-rs 0.4.10` exit 0，`--help` exit 0，未知参数 exit 2。
- 独立复验（另一只读代理审源码与日志，独立重跑测试）：**VERDICT: PASS**（`测试临时\v049_opt_20261231\v_verify_v0410.md`）；独立重跑 `tls_mimic` 36 passed / 0 failed；全量 lib 341 passed / 1 failed 经 v0.4.9 基线工作树复现同一失败，判为既有环境/基线问题。残余风险（不阻断，详见报告）：P-521/FFDHE 仅保留广告而本端不能生成，若源站 HRR 恰选这些组会 Unsupported 且当前重试不降级；既有 `poll_shutdown` 边界可能重复发 close_notify；读路径 drain 忽略 Pending 依赖标准 AsyncWrite 唤醒；0x11ec 的 HRR 与只读自动 flush 无专用单测（由日志旁证）。

### 压力测试补记（2026-12-31）

- 按项目专用 30 分钟隔离长稳流程补跑两轮（同已发布 exe，3,144 规则、每 2s 一请求、6 个公网 primary URL 轮转 + 回环、每 30s 采样、EWS 反证；采样/阈值未改）。**综合判定：未全绿**。首轮私有提交首→末 +9.36 MB＞8 MB 阈值（`priv_pass=false`），后半斜率 −4.43 MB/h、R²=0.132；次轮 +7.98 MB≤8 MB（仅低 0.02 MB）边界通过，峰值 27.33 MB@t=1710s、末点回落。两轮 p50 主口径漂移 −8.66%、+0.21% 通过，句柄非单调（198→207、204→213），请求成功 887/887、900/900、ERROR 0，EWS 工作集降 96.46%/98.70% 而私有提交零回落，收尾端口与进程清零。
- 判定：无确认内存泄漏或本版回归证据；旧版 v0.4.9 既往两轮也在 8 MB 附近一过一不过，差异处启动/分配器驻留与外部网络波动混杂，不能归因代码，也不能宣称压力通过。30 分钟轻载不等于高并发/2 或 24 小时/真实浏览器/87 万规则；本轮流量未触发出站恢复、KeyUpdate 或 HRR，功能证据仍为单测与四模式独立源站互通。不据此改码、重建或重发已发布二进制；仅文档补记不升版本。原始数据与独立复算见 `测试临时\v0410_stress_20261231`、`v0410_stress_rerun1_20261231` 与叶子页 `STRESS_VERIFY_v0.4.10_20261231.md`。

### 已知限制

- 专用长稳严格判据未全绿（一轮私有提交超阈；两轮合并非统计显著，长期斜率未证明）。
- 真实 ECH 仍未实现（仅 GREASE ECH 保形，同前）；真实 ECH 流量须作为透传/排除 MITM 边界处理。
- 本版仍有意不报价任何 0-RTT early_data，因此不会发送早期应用数据。
- HTTP/3/QUIC 未实现；现有代理只走 TCP/TLS 与 h2/http1.1，不声称支持 H3。立项须满足 `docs/H3_DECISION.md` 四项门槛。
- `supported_groups` 广告已原样保留，但本端可生成密钥共享的曲线仍受 ring 后端限制（X25519、P-256、P-384 与混合组 `0x11ec`）；P-521/FFDHE 等会保真出现在列表中但本端不生成对应 key_share；若没有可生成真实组仍 Unsupported；HRR 请求组仅上述可计算集合可用。
- 票据缓存仍为进程内内存、单次使用、取出即删、失败不归还，每 host 最多 4 张；入站/出站票据状态独立是 MITM 固有边界；可插拔存储/路由策略留给独立库提炼阶段评估，本版只增可观测性。
- 已知残余兼容性代价：`supported_groups` 原样保留后，P-521/FFDHE 等本端 ring 不能生成的组也照实广告；源站若在 HRR 点名这些组，本端只能报 Unsupported，当前 `tls_retry` 用同款 spec 重试仍会失败，后续应实现对应共享或在失败重拨时降级裁剪。
- 其余未在本版处理：真实 0-RTT、TLS1.2 恢复、TCP/IP 源栈指纹、记录层长度分布/填充、客户端证书、TLS1.2 套件覆盖、票据跨进程持久化、可插拔票据存储/路由策略；真实浏览器整轮长测未重跑。

## v0.4.9 — 2026-12-31

相对 **v0.4.8**（`a298c39`）的补丁更新：按「转发代理保真」目标修复 TLS 1.3 会话恢复的三项保真/稳健性缺口——不再凭空报价空 0-RTT、HRR 同连接续用 PSK、票据缓存按端口隔离且失败重试强制完整握手。

### 修复与改进

- **不再出站报价空 `early_data(0x002a)`（`crates/zen-net/src/proxy/tls_mimic.rs`）**：入站 rustls 服务端未开启 early_data（未设 `max_early_data_size`，入站浏览器不会带 0x002a）；v0.4.7/v0.4.8 在源站票据 `max_early_data>0` 时仍自造空 early_data、派生早期流量密钥并等待/发送 `EndOfEarlyData`，属于入站没有而代理自造。现恢复 ClientHello 只追加 `pre_shared_key`（始终最后）；删除 `early_cipher` 与 `EndOfEarlyData` 发送分支；EncryptedExtensions 出现 `early_data` 一律判协议错误；`max_early_data` 仅保留作票据缓存/日志诊断字段。
- **HRR 后同一连接续用 PSK 并重算 binder（`tls_mimic.rs`、`server.rs`）**：删除「恢复握手收到 HelloRetryRequest 即报错并重拨」；CH2 沿用 CH1 random/session_id，按 HRR 请求更新单组 key_share（cookie-only 保持原密钥共享），cookie 只写一层长度前缀，记录层版本 0x0303；按 RFC 8446 §4.2.11.2 以 `message_hash(CH1) || HRR 原文 || Truncate(CH2)` 重算 binder（SHA-256/SHA-384）。新增 HRR 严格校验：supported_versions 必须 TLS1.3、session_id 回显、套件在 CH1 报价内、key_share 恰为 2 字节 NamedGroup 且所选组必须在 CH1 的 supported_groups 内、不得是 CH1 的 key_share 已发送过的组（无 cookie 例外）、cookie 无尾随字节；PSK 套件哈希与 HRR 套件不一致时 CH2 放弃 PSK 走完整握手；PSK CH2 构造失败时同连接退回完整 CH2；最终 ServerHello 套件必须与 HRR 一致，源站选 PSK 但本端未报价则报错。日志补 `declined`（源站未接受出站 PSK）分支。
- **票据缓存键含端口，失败重试强制完整握手（`tls_mimic.rs`、`server.rs`、`mitm.rs`、`websocket.rs`）**：出站票据缓存键由「主机名+ALPN」改为「主机名（小写）+端口+ALPN」，避免同主机不同端口串票；`tls_retry` 的失败重拨使用 `MirrorSpec::for_fresh_retry()`（只清 `saw_psk`），重试仍为同款镜像 ClientHello 但不再取票/报价 PSK，避免二次消耗票据；恢复尝试/成功/未命中日志带端口。
- **项目规范**：新增根 `AGENTS.md`，固化版本号末段整数 +1、固定发布落点/命名、文档与叶子页唯一类目 `E:\zen-rs\reports\leaf\<主题>_<YYYYMMDD>.md`、隔离测试与保真红线。
- **版本**：`Cargo.toml` `[workspace.package] version` 0.4.8 → **0.4.9**，`Cargo.lock` 5 个 `zen-*` 包同步；`--version` → `zen-plus-rs 0.4.9`。

### 验证摘要

- `tls_mimic` 单元测试：**31 passed / 0 failed**（`build.ps1 test -p zen-net --lib tls_mimic`）；含恢复 Hello 永不报价 early_data（即使票据 `max_early_data=14336`）、EE 拒绝 early_data、独立 ring 原语 binder 预言机、三条 HRR 完整成功路径（SHA256 cookie+key_share P-384、SHA384 cookie-only、SHA256 key_share-only P-384；覆盖最终 ServerHello、加密 EncryptedExtensions/Finished、应用数据双向）、畸形 HRR 拒绝（key_share 1/3/4/5 字节、非 supported_groups 组、CH1 已发送组即使带 cookie 也拒绝、cookie 尾随字节）、票据键含端口与 fresh-retry。
- 全量 `zen-net --lib`：**336 passed / 0 failed / 2 ignored / 1 filtered out**；跳过的 1 项为既有基线失败 `app::reload_tests::start_after_stop_reuses_engine_when_inputs_unchanged`（单跑仍 left:3 right:1，位于未改动 `app.rs`）；2 ignored 为真实根库/注册表手动用例。
- 最终成品隔离真机（`--headless --debug-instance --data-dir … --ca-dir … --port 0`，探针 `probe_resume.py dl.google.com /generate_204`）：5 轮×2 连接（首连全新、次连恢复）**两连接均 204，共 10/10 响应 204**；每轮入站 `reused=True`；日志 5 次「出站 TLS1.3 会话恢复成功」，`源站接受 0-RTT early_data`=0、`EndOfEarlyData`=0、`bad_record_mac`=0、`declined`=0、`[ERROR]`=0。真实源站未触发 HRR，HRR 结论来自确定性 mock 单测。
- 构建与冒烟：隔离 target `E:\zen-rs\zen-target-release-v0.4.9`，`build.ps1 build --release` EXIT=0；产物 `zen-plus-rs-v0.4.9-windows-x64.exe` **21,583,872 字节**，SHA256 `91328557e2cede1273eff562c0c285001bcceec4b74f0cf7c245806bfa13eb83`；`--version` → `zen-plus-rs 0.4.9` exit 0，`--help` exit 0，未知参数 exit 2。
- 独立复验（另一只读代理审 diff、源码、测试并独立重跑）：**verdict=PASS**；残余风险：HRR 全链路仅 duplex mock，mock 服务端复用生产密钥调度/记录层，未做真实源站 HRR 与 RFC 8448 固定向量；PSK CH2 构造失败回退仅静态审查；哈希不一致后仅验证到 CH2 发出。

### 已知限制

- 真实 ECH 仍未实现（仅 GREASE ECH 保形，同 v0.4.7/v0.4.8）；真实 ECH 流量须作为透传/排除 MITM 边界处理。
- 本版有意不报价任何 0-RTT early_data，因此不会发送早期应用数据；这是为避免自造入站不存在的指纹，并非回退。
- HRR 请求本端 ECDH 不支持的组（如混合组 0x11ec 或不支持的曲线）仍返回 Unsupported，并由上层 `tls_retry` 以完整握手重拨；真实源站触发 HRR 的场景未在真机复现。
- 票据缓存仍为进程内内存、单次使用、取出即删、失败不归还，每 host 最多 4 张；入站/出站票据状态相互独立是 MITM 固有边界。
- 其余透传/覆盖边界未在本版处理：真实 0-RTT、TLS1.2 恢复、HTTP/3/QUIC、TCP/IP 源栈指纹、KeyUpdate 写方向、`supported_groups` 裁剪、客户端证书等；未重跑长稳与真实浏览器整轮长测。

## v0.4.8 — 2026-12-30

相对 **v0.4.7**（`10e46e9`）的补丁更新：修复 TLS 1.3 会话恢复被源站接受 0-RTT 时 `EndOfEarlyData` 用错加密密钥导致的连接失败（表现为运行一段时间后大量站点 502）。

### 修复

- **TLS 1.3 0-RTT `EndOfEarlyData` 密钥与消息顺序（`crates/zen-net/src/proxy/tls_mimic.rs`）**：
  - `Tls13KeySchedule::early_cipher` 按 RFC 8446 §7.1 从 PSK 派生 client early traffic secret（`c e traffic`，transcript 为 ClientHello），用早期流量密钥加密并发送 `EndOfEarlyData`，随后恢复握手密钥写后续握手消息；发送顺序提前到 ALPS 客户端 EncryptedExtensions 与客户端证书/Finished 之前，与 BoringSSL / rustls 一致。
  - 根因：v0.4.7 在源站接受 `early_data` 后，仍用服务器 Finished 后的握手密钥加密 `EndOfEarlyData`，且排在 ALPS 应答之后；源站按早期密钥解密失败返回 `bad_record_mac(20)` alert，导致该连接请求失败。日志统计 660 次相关失败全部紧随“出站会话恢复成功 + 源站接受 0-RTT”路径，全新握手不受影响。
- **版本**：`Cargo.toml` `[workspace.package] version` 0.4.7 → **0.4.8**，`Cargo.lock` 5 个 `zen-*` 包同步；`--version` → `zen-plus-rs 0.4.8`。

### 验证摘要

- `tls_mimic` 单元测试：**23 passed / 0 failed**（`build.ps1 test -p zen-net --release --lib tls_mimic`）。
- 真实源站会话恢复探针（`E:\zen-rs\fp-audit-20261230\probe_resume.py`，Python 3.12 TLS 1.3 会话复用经隔离代理访问 `dl.google.com:443/generate_204`）：
  - v0.4.7 旧 exe：恢复连接 3/3 返回 **502 Bad Gateway**（日志“源站接受 0-RTT early_data：已发送 EndOfEarlyData”，随后上游请求失败 connection error）。
  - v0.4.8 新 exe：恢复连接 **5/5 返回 204 No Content**，日志 6 次“已用早期流量密钥发送 EndOfEarlyData”，`bad_record_mac` 计数 **0**。
- 全量 `zen-net --lib`：328 passed / 1 failed（失败为 `app::reload_tests::start_after_stop_reuses_engine_when_inputs_unchanged`，位于未改动的 `app.rs`；本次仅改动 `tls_mimic.rs`，未确认是否 v0.4.6 既有环境相关失败）/ 2 ignored。
- 发布构建：隔离 target `E:\zen-target-release-v0.4.8`，`build.ps1 build --release` EXIT=0；成品 `zen-plus-rs-v0.4.8-windows-x64.exe` **21,582,336 字节**，SHA256 `bac668c7f2db8017608272923bbc4e2b85e833216086fb5512d3a27d033367bd`。

### 已知限制

- 真实 ECH 仍未实现（同 v0.4.7 限制）。
- 0-RTT 仅发送空早期数据；恢复握手遇到 HRR 仍回退完整握手。
- 未重跑 30 分钟/2 小时长稳；真实浏览器长轮（视频）未复跑。

## v0.4.7 — 2026-12-30

相对 **v0.4.6**（`093db3f`）的补丁更新：出站 TLS / HTTP/2 指纹镜像进一步对齐 Chrome 159，新增 TLS 1.3 1-RTT 会话恢复。

### 修复与改进

- **ALPS 协商对齐（`crates/zen-net/src/proxy/tls_mimic.rs`、`crates/zen-net/src/cert/ca.rs`）**：识别当前码点 `0x44cd` 与旧码点，并在源站接受时按 Chromium 的空 HTTP/2 应用设置回发客户端 EncryptedExtensions；修复了源站返回 ALPS 后不回应导致部分 Google 站点 502 的问题。
- **混合密钥交换对齐**：新增 RFC 10024 混合组 `0x11ec`（ML-KEM-768 + X25519），按 Chrome 结构生成 1216 字节客户端密钥共享并完成共享密钥计算；其余密钥交换保持 Chrome 镜像。
- **HTTP/2 帧与优先级对齐**：恢复了无请求体请求的 HEADERS PRIORITY 标志镜像，入站/出站 SETTINGS、窗口增量、伪头顺序与常规头序保持此前的 Chrome 对齐；保留“空体才 HEADERS+END_STREAM、带体请求不丢正文”的行为约束。
- **压缩证书解析修复**：支持 RFC 8879 `CompressedCertificate`（zlib/brotli/zstd），修复部分源站握手解析失败。
- **重试不降级指纹**：镜像 TLS 握手首次失败后的重试继续使用同款 Chrome 镜像 ClientHello，不再切换为保守降级指纹。
- **TLS 1.3 会话恢复（`tls_mimic.rs`、`ca.rs`、`mitm.rs`、`tls.rs`）**：入站与出站共享票据签发配置；出站按主机缓存源站 NewSessionTicket，后续连接发送带 PSK/binder 的恢复 ClientHello；入站关闭 TLS 1.3 票据签使入站/出站 PSK 行为保持一致；恢复遇到 HRR 时回退完整握手。
- **0-RTT 报价（仅单测覆盖）**：源站票据 `max_early_data>0` 时，恢复 ClientHello 在 PSK 之前追加空 `early_data(0x002a)` 扩展；源站接受时按 RFC 8446 在客户端 Finished 前补发 `EndOfEarlyData`。本端不发送 0-RTT 应用数据。
- **版本**：`Cargo.toml` `[workspace.package] version` 0.4.6 → **0.4.7**，`Cargo.lock` 5 个 `zen-*` 包同步；`--version` → `zen-plus-rs 0.4.7`。

### 验证摘要

- `tls_mimic` 单元测试：**23 passed / 0 failed**（含恢复 Hello、票据缓存、0-RTT 报价扩展顺序、EncryptedExtensions early_data 解析）。
- 集成回归：`h2_inbound_mirror_test` 3 passed、`tls_mirror_retry_test` 2 passed、`tls_verifier_recovery_test` 1 passed，合计 6 项全过。
- v0.4.7 候选真机（Chrome 159）：`tls.peet.ws` 的 JA4、JA4_r、peetprint、Akamai HTTP/2 指纹与直连 Chrome 的对照结果为 EQUAL；`httpbin.org/anything`、`bilibili.com`、`gstatic.com` 页面/接口请求正常；TLS1.3 1-RTT 会话恢复日志确认成功。
- 发布构建：隔离 target `E:\zen-rs\zen-target-release-v0.4.7`，`build.ps1 build --release` EXIT=0；成品 `zen-plus-rs-v0.4.7-windows-x64.exe` **21,579,264 字节**，SHA256 `040e3686dda4fde33bcc73ba5901de692ba6c1926aa8b58a026a5d776ca85116`。
- CLI 冒烟：`--version` → `zen-plus-rs 0.4.7`（exit 0）；`--help` → exit 0；未知参数 → exit 2。

### 已知限制

- **真实 ECH 未实现**：仍只保留 GREASE ECH 镜像，不读取 HTTPS DNS 中的 ECHConfig，也不执行 HPKE 加解密/accept_confirmation；当前网络环境（DoH 不可用/超时、部分 Google 域名出站 10053）也无法取得端到端验证条件。
- **0-RTT 未取得真机接受样本**：只有单测覆盖报价路径与 EndOfEarlyData 逻辑，未在 `max_early_data>0` 源站的新连接恢复握手上取得端到端成功样本。
- 会话票据缓存为进程内内存、单次使用、每 host 最多 4 张；恢复遇到 HRR 回退完整握手。
- 未执行长时间压力测试（30 分钟/2 小时 soak 未在本版本重跑）；真实浏览器整轮长测与真实风控 A/B 未做。

## v0.4.6 — 2026-12-27

相对 **v0.4.5**（`42d362c`）的补丁更新：修复入站 HTTP/2 请求头列表被过早按 16 KiB 拒绝的问题。

### 修复

- **入站 HTTP/2 请求头列表上限与 Go 原版对齐（`crates/zen-net/src/proxy/mitm.rs`）**：
  - hyper 默认的 16 KiB 请求头列表上限，会让较长但合法的 URL 查询参数请求在进入过滤规则前被 h2 协议栈直接返回 431（空的协议层响应，不经过过滤器）。
  - 显式设置 `max_header_list_size` 为 1,048,896 字节（1 MiB 加 HTTP/2 每字段 32 字节计数，共 10×32；与 Go 原版默认一致）。超过上限的请求仍会被拒绝。
  - 新增回归测试（`crates/zen-net/tests/h2_inbound_mirror_test.rs`）：16,384 与 1,048,895 字节请求通过完整代理链路到源站（200），1,048,896 字节返回协议层 431（空响应头）。
- **版本**：`Cargo.toml` `[workspace.package] version` 0.4.5 → **0.4.6**，`Cargo.lock` 5 个 `zen-*` 包同步；`--version` → `zen-plus-rs 0.4.6`。

### 验证摘要

- 定向回归 `cargo test -p zen-net --test h2_inbound_mirror_test -- --test-threads=1`：**3 passed / 0 failed**（h1 与 h2 入站镜像、头列表边界回归）。
- 发布构建（隔离 target `E:\zen-rs\zen-target-release-v0.4.6`，`build.ps1 build --release`）：EXIT=0；产物 `zen-plus-rs-v0.4.6-windows-x64.exe`，**21,447,680 字节**，SHA256 `8cc9425dcbb5f69871648f694ad31d862a2203f51901f2492051bab4288eb80d`。
- CLI 冒烟：`--version` → `zen-plus-rs 0.4.6`（exit 0）；`--help` → exit 0；未知参数 → exit 2。
- 用户端实测：原本触发 431 的抖音评论请求恢复正常（用户 2026-12-27 反馈）。

### 未包含 / 已知限制

- 上限仍为 1,048,896 字节，超过这个大小的请求仍会被拒绝；没有取消限制。
- 本次没有重新跑全量工作区测试、长时间稳定性或高并发压测；只在 v0.4.6 上做了定向回归、发布构建和 CLI 冒烟。
- 其它已知限制沿用 v0.4.5 的说明。

### 升级与回退

- 升级：从 [Releases](https://github.com/wlfzsd/ZEN-RS/releases/tag/v0.4.6) 下载 `zen-plus-rs-v0.4.6-windows-x64.exe`（21,447,680 字节），用 `SHA256SUMS.txt` 校验 SHA256 → 退出正在运行的 ZEN-RS → 保留旧 exe 备份后替换 → 启动。
- 回退：退出 0.4.6，重新运行旧 exe（v0.4.5 等旧资产仍在 Releases）。配置/数据目录 `%AppData%\Zen`、`%LocalAppData%\Zen` 与旧版兼容。

## v0.4.5 — 2026-12-20

相对 **v0.4.3**（`f8ee2b9`）的更新；版本号从 0.4.3 直接升到 0.4.5（跳过 0.4.4）。本版修复过滤器列表「自定义」订阅没有删除入口的问题，并同步 README / CHANGELOG。

### 修复

- **自定义订阅可删除（`crates/zen-gui/src/ui/filters.rs`）**：
  - 过滤器列表 → 自定义：每条自定义订阅下新增「删除」按钮（垃圾桶图标、危险色描边）。仅自定义类型显示；其它列表不受影响。
  - 点击弹出二次确认窗（显示订阅名，说明删除后从过滤器列表配置中移除该订阅、无法撤销、需要时可重新添加相同 URL）；「确认删除」才真正删除，「取消」不改任何状态。
  - 删除通过 `ConfigStore::remove_filter_list` 写回配置；成功提示「已删除自定义列表：…」并触发刷新；失败提示「移除过滤列表失败：…」并保留订阅。代理运行中按钮禁用，并提示「请停止代理以删除此过滤列表」。
  - 新增 5 项离屏 egui 交互测试：点击删除→确认→配置与磁盘同步移除；取消保留；运行中禁用；失败路径保留订阅；特殊字符名、多条列表与删空到空状态等边界。
- **版本**：`Cargo.toml` `[workspace.package] version` 0.4.3 → **0.4.5**，`Cargo.lock` 5 个 `zen-*` 包同步；`--version` → `zen-plus-rs 0.4.5`。

### 验证摘要

- 发布构建（隔离 target `E:\zen-target-release-v0.4.5`，`build.ps1 build --release`）：EXIT=0；产物 sha256 `72d8eee88d13b1f9b0be322f1c7efe01935bc68ca915cd6af3b76f67509213b6`。
- CLI 冒烟：`--version` → `zen-plus-rs 0.4.5`（exit 0）；`--help` exit 0；未知参数 exit 2。
- `filters::` 单元/渲染测试 **14 passed / 0 failed**（含 5 项新增删除测试）。
- `zen-gui` 全量 **142 passed / 0 failed**。
- `build.ps1 test --workspace --no-fail-fast`：110 套件，**1428 passed / 1 failed / 21 ignored**。唯一失败为既有 `zen-net` 的 `app::reload_tests::start_after_stop_reuses_engine_when_inputs_unchanged`；在未改基线 `f8ee2b9` 上同样失败（left: 3 right: 1），不在本版改动面，未修。
- 独立 S4 复验 verdict：**PASS-WITH-RISK**；`RECORD=PASS`、`CORPUS=PASS`（复验记录保存在本轮工作区，未入库）。

### 已知限制

- 未启动真实主窗口做人工验收；原生 GUI 的深/浅主题像素对照未做（egui 离屏渲染测试覆盖了按钮、确认窗、取消、禁用与失败路径）。
- 未做性能/内存基准复测（对比数据沿用 v0.4.1 时点，不是本版实测）。
- v0.4.3 以来既有的 `zen-net` reload 测试失败未修。
- 自更新仍只下载、校验并暂存，不自动替换正在运行的 exe。

### 升级与回退

- 升级：从 [Releases](https://github.com/wlfzsd/ZEN-RS/releases/tag/v0.4.5) 下载 `zen-plus-rs-v0.4.5-windows-x64.exe`（21,447,680 字节），用 `SHA256SUMS.txt` 校验 SHA256 → 退出正在运行的 ZEN-RS → 保留旧 exe 备份后替换 → 启动。
- 回退：退出 0.4.5，重新运行旧 exe（v0.4.3 等旧资产仍在 Releases）。配置/数据目录 `%AppData%\Zen`、`%LocalAppData%\Zen` 与旧版兼容。

## 文档更新（不升版本）— 2026-12-18

本次仅更新 README 与文档，**无源码/功能改动，不升版本、不发新 Release**；最新发布仍为 **v0.4.1**。此前 2026-12-17 曾误将纯文档更新作为 v0.4.2 提交并发布；2026-12-18 已撤回该 Release 与 tag，`Cargo.toml`/`Cargo.lock` 恢复为 0.4.1，源码与 `8ccd104`（v0.4.1）一致；v0.4.1 的 exe 与 `SHA256SUMS.txt` 仍是当前发布资产。

### 文档与口径

- **README 中英文重写**（按 2026-12-17 round5 同口径实测与审校）：按“是什么 / 能解决什么问题 / 与 zen-desktop v0.31.2 的实测 / 原包流量能力 / 仍落后之处 / 测量边界 / 下载与使用”组织；全文统一称 zen-desktop 并带链接（不写“官方/official”）；补同口径实测表（T4 工作集 291.90 vs 427.71 MB、−31.75%；私有提交 297.37 vs 466.87 MB、−36.31%；T1 引擎净工作集 256.93 vs 260.16 MB、−1.24%；装载+收尾 1,324.7 vs 702.2 ms、zen-desktop 耗时约为 53%；峰值 374.65 vs 427.71 MB、−12.40%，装载期瞬间 374.65 vs 294.39 MB、+27.27%）；请求速度 82.5 µs 标注为 2026-12-17 01:11 T1 旧测（v0.4.1 未重测）；把“202 对 236 字节/条”跨量具对比标注作废（改引 T4 留存）；规则数 864,775 vs 867,567 的差异注明来自解析语义。数据来源 `final\mem_round5_20261217\same_ruler\SAME_RULER_VERDICT_20261217.md`。
- **对比文档更名与更正**：`docs/COMPARISON_ZENDESKTOP.md`（原对比文档更名）；顶部加 round5 同口径更正（旧“zen-desktop 内存更省 / 高 16.5%”结论作废，§0–§10 降级为历史口径记录）；`docs/ARCHITECTURE.md`、`docs/PENDING_DECISIONS.md`、README 与本文链接同步；`docs/PENDING_DECISIONS.md` 的 i18n/selfupdate/head-abort 状态与 §10 收尾项改为最终结论（无“待 Lead 补”）。
- 验证：无源码改动（`git diff 8ccd104 -- crates build.ps1 Cargo.toml` 仅版本/文档项为零）；文档检查：README 禁用词（“官方 / official / 你是谁 / 你能干什么”）0 命中、旧对比文档名残留 0、占位哈希 0、README 本地链接均存在、`git diff --check`（CRLF 例外）通过。不新增 exe/资产；用户运行中的 v0.4.1（PID 83352）未被触碰。

## v0.4.1 — 2026-12-17

相对 **v0.4.0**（`061c3da`）的补丁更新：**托盘点击/菜单「显示窗口」恢复并前置窗口** + 新增 **`--debug-instance` 调试实例模式**（`cand/tray-debug-20261217@edb497f`，`merge --no-ff` 入 `release/v0.4.1`）**＋ `apply_badfilters` 收尾并行只读扫描（O2-only；`cand/loadopt-safe-20261217@4c04bac`，`cherry-pick` → `484341a`，default-on、`ZEN_BADFILTER_PARALLEL=0` 可回退串行）**。**不改变过滤/代理/规则判定**（O2 只并行只读扫描，收集顺序/规则集/裁决/计数不变），不改 i18n/selfupdate 逻辑；**不含** E1 raw v2/v3、O1a（`cb7ca87`，同一 loadopt-safe 候选的零拷贝 scan，待干净 ABBA）、`opt/load-20261217` 其余部分、leaf_off、P1-a、B05、tree-alt/raw-alt（仍待用户裁决，见 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)）。

### 修复与新增

- **托盘点击可靠显示窗口（任务 A；`crates/zen-gui/src/{app.rs,tray.rs,tray_show.rs}` + `crates/zen-gui/Cargo.toml`/`Cargo.lock`）**：
  - 根因（winit 0.30.13）：`set_visible` / `set_minimized` 经 `thread_executor.execute_in_thread` 排队，`focus_window()` 同步且入口要求 `is_visible && !is_minimized && !is_foreground`——同一帧连发 `Visible(true)`/`Minimized(false)`/`Focus` 时首次 Focus 很可能在状态应用前被丢弃；Windows 前台锁也会拒绝后台/托盘回调的 `SetForegroundWindow`。
  - 改法：`show_window` 保留原有 `Visible(true)`/`Minimized(false)`/`Focus` 并登记 `pending_show`；后续 1–3 帧（节流 ~16–50 ms repaint）重试 Focus 并做 Win32 原生兜底（`ShowWindow(SW_RESTORE)`、`SetForegroundWindow`/`BringWindowToTop`/`SetWindowPos`，必要时 `AttachThreadInput` + 瞬时 `HWND_TOPMOST→HWND_NOTOPMOST` 翻转，**无条件恢复 `HWND_NOTOPMOST`**，不留 TOPMOST；仍失败 `FlashWindowEx` 闪烁任务栏 3 次 + WARN，并由 `pending_show` 清理）；HWND 由 `eframe::Frame: HasWindowHandle` 取本进程窗口（不按标题查找，避免多实例误伤）。
  - 入口统一：托盘左键、菜单「显示窗口」、`WakeWatch` 唤醒都走 `show_window`；已可见但被遮挡时再点托盘也会重试置前；重复点击重置重试；X 关闭仍隐藏到托盘、菜单「隐藏窗口」/退出语义不变（隐藏/退出优先，取消未完成的显示兜底）；新增 `tray_show.rs`（402 行）、`raw-window-handle = "0.6"`（与 eframe 0.38→winit 0.30 已锁 0.6.2 同版；`Cargo.lock` +1 行，无新传递依赖树）。
  - 调试钩子：`ZEN_DEBUG_TRAY_SELFTEST=1`（**仅 `--debug-instance` 生效**）启动约 2 s 后自动执行 最小化→显示→隐藏→显示，日志 `ZEN_TRAY_SELFTEST result=PASS|FAIL`；普通实例忽略；自测注入走与真实托盘事件同一 `pending` 队列。**该钩子依赖桌面允许前台切换才可能 PASS**（强前台锁环境会 `result=FAIL`，但窗口可见/恢复通常已成功——判据叠加了 foreground，S4 列为非阻塞噪声）。
  - **已知限制与验证（如实）**：独立 S4（s4-reqp，`S4_TRAY_DEBUG_VERIFY.md`，对象 `edb497f`）：**PASS-WITH-RISK / 0 blocker**——最小化（iconic=1）→ 恢复 `visible=1 iconic=0`（3.5 s）、隐藏→恢复（6.0 s）、末样本 11.7 s 仍可见；全程 89 个采样 `topmost=0`、无 TOPMOST 残留。**“点击托盘后取得前台”未能在 S4 当前桌面独立确认**：Chrome 活跃占用前台触发 Windows 前台锁，候选自测 `result=FAIL`（`foreground=0`），同环境最小 winit 对照探针同样失败 → **升级后请实点一次托盘图标确认窗口显示/到前台**；若其他应用正全屏/活跃占前台，Windows 可能只允许恢复显示 + 任务栏闪烁而拒绝抢前台（系统前台锁限制；本实现不永久置顶）。S4 另记非阻塞发现：selftest 把“恢复显示”与“取得前台”绑成同一 PASS 判据导致强锁环境误报；重试窗实际约 152–181 ms；`--data-dir` 不隔离 config/CA（见下）。
- **新增 `--debug-instance` 调试实例模式（任务 B；`crates/zen-gui/src/main.rs`）**：
  - 归 GUI 模式（不额外弹控制台，但 `--help` 列出）；**跳过单实例互斥量、不调用 `notify_running_instance()`**，不唤醒/不激活/不弹起正在运行的正式实例，可与主程序并存；启动日志写一行（`<data-dir>\logs\zen-plus-rs.log`）：「调试模式：--debug-instance 已启用（跳过单实例互斥；不调用 notify_running_instance、不唤醒/不激活/不弹起已运行实例；可与其它实例并存；data_dir=…）」；无该旗标时普通模式「第二实例→唤醒已有窗口→退出」行为不变；`--debug-instance` 与 `--headless/--hidden` 同用无害；`--debug-instance=1` 视为未知参数（rc=2）。
  - 用法：`zen-plus-rs.exe --debug-instance --data-dir <独立目录> [--port 0]`；**`--data-dir` 只隔离数据目录（日志/更新暂存/数据），不隔离配置与 CA**——配置默认 `%AppData%\Zen`、CA 默认 `%LocalAppData%\Zen\ca` → 隔离测试请另配 `ZEN_PLUS_CONFIG_DIR=<独立目录>` 与 `--ca-dir <独立目录>`，勿用默认用户 config/CA；**沙箱/测试实例禁止 `--install-ca`**。独立 S4 实测：`--help` 含旗标 rc=0；`--debug-instance --data-dir <隔离> --port 0` 候选 PID 存活 12 s+、日志恰 1 行调试模式、用户实例不变/未被激活、仅按记录 PID 结束自身。
  - 新增单测（parse_args 识别、`gui_needs_single_instance` 对 `--debug-instance` 为 false、普通模式仍 true、帮助文本含旗标等；见 `main.rs` tests）；`--help`/README/`docs/ARCHITECTURE.md` 已列。
- **文档与发布**：README（运行示例、托盘与 `--debug-instance` 说明、`--data-dir` 隔离边界、Releases v0.4.1 行、Release 构建行、已知限制）、`docs/ARCHITECTURE.md` CLI 行、`docs/PENDING_DECISIONS.md` 增补 v0.4.1 快照说明；`AGENTS.md` 测试纪律（启动 GUI 测试进程必须带 `--debug-instance` + 独立 `--data-dir`，禁止触发用户正在运行的主实例）写在主工作区 `zen-plus-rs/AGENTS.md`（非 git 跟踪文件，不随仓库发布）。
- **`apply_badfilters` 并行只读扫描（O2-only；`crates/zen-rules/src/networkrules.rs` +130/−13，`4c04bac`）**：
  - 改法：仅把 `apply_badfilters` 中对 `build.primary.all_slice()` 的只读扫描抽为纯函数 `scan_badfilter_rule`（新增 `BadfilterScanHit`），规则数 ≥ 8192 且线程数 >1 时用 `std::thread::scope` 按 chunk 并行 `filter_map`，再**按原索引顺序**收集/提交（不改提交顺序、不改规则集/裁决/计数、无新增 `unsafe`；O1 的扫描/`network_index` 路径原样保留）。`build.primary` 为只读共享；`apply_badfilters` 的原有计数/日志/错误语义不变。
  - 开关/回退：默认开启（线程数默认 `available_parallelism().min(8)`）；`ZEN_BADFILTER_PARALLEL=0` 强制走原串行逐条路径；`ZEN_BADFILTER_THREADS=1..64` 可调（越界/非法回默认）；或 `git revert 484341a`。
  - 验证与取舍（如实）：独立 S4（verify-flatfirst，`final\mem_round4_20261217\S4_LOADOPT_SAFE_VERIFY.md`，对象 `4c04bac`）：**PASS-WITH-RISK / 0 blocker**（582 passed / 0 failed / 16 ignored、workspace check rc=0；12 行旧 harness raw ABBA 语义全等：TSV/verdict/detail/applied/blocked/redirected 逐位一致；无新增 `unsafe`/依赖/配置口径变化）。收益：finalize 三形状 **−3.9%～−8.9%**（实现方口径；bench r4_o2 初步 −9%～−11%），total −0.2%～+0.7%（小样本）；热路径三形状 mean −1.25%～+0.96%、无稳定回退（`r4_o2b` bare_x 干净行 mean +1.3%、p99 略高；Lead 判定在“负面不大”口径内）；res_hit mean 初步 −1.78%。未测：87 万规则/长稳、33k 以外规模、真实浏览器整轮；**O1a 未包含**（待干净 ABBA 后另议）。
- **版本**：`Cargo.toml` `[workspace.package] version` 0.4.0 → **0.4.1**；`Cargo.lock` 5 个 `zen-*` 包同步；`--version` → `zen-plus-rs 0.4.1`。发布提交为 `v0.4.1` tag 所指提交（`release/v0.4.1` → `master`，annotated tag `v0.4.1`；其父 `7a8da5a` = `061c3da` + 候选 `edb497f` 的 merge，另含 O2-only `484341a` = cherry-pick `4c04bac`）。

### 验证摘要（本轮合并树，release 配置；隔离 target `E:\zen-target-release-v0.4.1`，日志 `final\v0.4.1\logs\`）

- 合并：`release/v0.4.1`（从 `061c3da`）`git merge --no-ff cand/tray-debug-20261217`（`edb497f`，8 文件 +1107/−11）**无冲突** → `7a8da5a`；`git cherry-pick 4c04bac`（O2-only，1 文件 +130/−13）**无冲突** → `484341a`；再加版本 0.4.1 + 发布文档提交（即 `v0.4.1` tag 所指提交）。`git diff --check`（CRLF 例外）通过。
- 独立 S4（`S4_TRAY_DEBUG_VERIFY.md`，sha256 `3841ae2bc4d05b3b3a12fc986ad325d8731c57b6d0802ac548cea285783a8886e`；对象 `edb497f`）：**PASS-WITH-RISK / 0 blocker**；自建 worktree/target 构建 EXIT=0（候选 exe sha `c76cfb51…599c0`）；`-p zen-gui` 137+6 tests 全过；`check --workspace` EXIT=0；`--debug-instance` 实机 PASS；最小化/隐藏→恢复可见 + 全程 topmost=0 独立 Win32 采样证实；**“点击托盘取得前台”在当前桌面未独立确认**（见上，需用户实点一次确认）。
- 发布轮（最终 HEAD = 含 O2-only，`E:\zen-target-release-v0.4.1`）：`cargo check --workspace --tests` **EXIT=0**（9 s 增量；tray 树 42.8 s）；`-p zen-rules` release **389 passed / 0 failed / 15 ignored**（204.3 s，38 个 test-result）；`-p zen-filter --features real-rules --lib` **48 passed / 0 failed / 1 ignored**（32 s）；`-p zen-gui` release 全量 **137 passed + 6 passed / 0 failed**（89.9 s；2 个 test-result：`main.rs` 137、`quit_hidden` 6）；日志 `logs\o2_*.log`、`logs\o2_validation_summary.txt`。
- 独立 S4（O2-only，`S4_LOADOPT_SAFE_VERIFY.md`，对象 `4c04bac`）：**PASS-WITH-RISK / 0 blocker**（582 passed / 0 failed / 16 ignored；workspace check rc=0；12 行 raw ABBA 语义全等）。
- 冒烟（`final\v0.4.1\smoke\`，`Start-Process -Wait`，v0.4.1 exe）：`--version` → `zen-plus-rs 0.4.1`（exit 0，18 B）；`--help` → exit 0，2,594 B 且含 `--debug-instance`；未知参数 `--no-such-flag-v041` → exit 2（stderr 2,644 B，首行「参数错误：未知参数：--no-such-flag-v041」）；`--debug-instance --version` / `--debug-instance --help` 隔离（exit 0，输出同普通 `--version`/`--help`，不弹黑窗、不启动 GUI 常驻）。
- **未跑**：`build.ps1 test --workspace` 全量 workspace（约 10 分钟）、33k parity/ABBA/内存/真实浏览器/八项验收/soak（候选仅改 zen-gui 托盘/CLI 与 zen-rules 的 `apply_badfilters` 只读扫描，未改过滤判定；沿用 v0.3.0/v0.4.0 口径，不冒充本轮实测）；真实桌面点击托盘/前台恢复由用户实测确认（S4 强前台锁环境未取得独立前台证据）。

### 升级与回退

- 升级：在 [Releases](https://github.com/wlfzsd/ZEN-RS/releases) 下载 `zen-plus-rs-v0.4.1-windows-x64.exe`（用 `SHA256SUMS.txt` 校验）→ 退出正在运行的 ZEN-RS → 用新 exe 替换旧文件（保留旧 exe 备份）→ 启动；升级后请实点一次托盘图标确认窗口显示/到前台。**发布时点用户运行中的 v0.4.0 实例（PID 79204，16:03:16 启动）未被触碰/覆盖**；`E:\zen-target\release\zen-plus-rs-v0.4.0.exe`、`zen-plus-rs-v0.3.0.exe` 保持不变；v0.4.0/v0.3.0/v0.2.0 资产保留供回退。
- 回退：退出新实例，重新打开保留的旧 exe（或重新下载 v0.4.0 资产）；配置 / 数据目录 `%AppData%\Zen`、`%LocalAppData%\Zen` 与旧版兼容。

## v0.4.0 — 2026-12-17

相对 **v0.3.0**（`b5e8464`）的更新：i18n 多语言、selfupdate 自更新（检查+下载+校验+暂存）、m00900 HEAD-abort 与文档修复四个分支合入（`release/v0.4.0` → `master`，发布提交为 `v0.4.0` tag 所指提交，tag `v0.4.0`）；**不含** E1 raw v2/v3、`opt/load-20261217`、leaf_off、P1-a、B05、tree-alt/raw-alt（均未合入，见 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)）；**不改过滤判定**（B05 未合入，33k 语料规则数与判定基线不变）。

### 新增与变更

- **界面多语言 i18n（12 语种全 UI）**（`feat/i18n-full-20261217`：`27eede5` + `5cd3cb3`；`crates/zen-gui/src/i18n.rs` + `crates/zen-gui/src/locales/*.json` 12 份官方 v0.31.2 词表 + 全 UI 接线；`docs/I18N.md` 随分支入仓）：
  - 语言下拉 12 项（en-US / de-DE / kk-KZ / ru-RU / zh-CN / zh-TW / ja-JP / it-IT / tr-TR / fr-FR / vi-VN / hu-HU，顺序同官方）。
  - 回退规则：zh-CN 中文；en-US 英文；zh-TW 先官方反查、未命中回退简体中文；其余 10 语种先官方反查、未命中回退英文（不出现中文/空串）。`t`/`ts`/`tr` 统一实现，`trf!` 负责 `{}` 动态模板插值。
  - 覆盖：UI 生产段裸中文 **191 → 0**（首屏/向导/toast/设置/过滤器/日志/规则/状态全部接入；旧报告“125 条”为旧脚本把首个 `#[cfg(test)]` 当生产段结尾的少算）。词表 12 份各 162 key、无空值、占位符一致（单测逐 key 锁定）。
  - **第二轮 `4575418`**（`fix(i18n): localize GUI error paths and resolve ambiguous zh labels`，8 文件 +258/−75：`app.rs`/`i18n.rs`/`main.rs`/`open_url.rs`/`sysints.rs`/`ui/mod.rs`/`ui/settings.rs`/`docs/I18N.md`）：本地化 `open_url`/`sysints` 错误路径、以 `tr_key` 消解歧义 zh 标签（如 `filterTypes.custom`）、`i18n` 9 测试扩展；调用点 301（223 `t/ts/trf!` + 76 `tr` + 2 `tr_key`）。
  - **残余（如实）**：官方仅 162 key，移植新增文案不在官方词表 → 10 语种显示英文、zh-TW 显示简体（有意兜底，非机器猜译）；外围非界面中文 **160 条（64 条未接线；第二轮后）**：CLI（`main.rs`/`quit.rs`）、托盘（`tray.rs`）、`fonts.rs` 字体/单实例告警、Mock 后端错误串、部分 `sysints` 与日志锚点不随语言切换；`zen-net` 原始中文错误串（列表下载失败/检查更新超时/代理未运行等）、Windows 本地化错误串、用户数据仍可能经 toast/状态行显示中文；后端 `internal/i18n` 错误页词表未接入；未做真实 GUI 截图/像素级复验（更长外文可能影响控件宽度/换行，现有 6 个离屏渲染测试通过）。
- **自更新：检查 + 自动下载 + SHA-256 校验 + 暂存**（`cand/selfupdate-v0.4.0-20261217`：`86ef7d6` + `7b5ae26`；`zen-core/src/update.rs`、`zen-net/src/selfupdate.rs`、`zen-net/src/app.rs`、`zen-gui/src/{app.rs,backend.rs,ui/settings.rs}`、`docs/SELFUPDATE.md`）：
  - 默认源：`update.manifestUrl` 为空（默认、GUI 无入口）时查 `api.github.com/repos/wlfzsd/ZEN-RS/releases/latest`；`manifestUrl` 非空保留旧 manifest 只读路径（不下载）。
  - 策略语义不变：`Prompt`（默认）只检查并报告有新版、不下载；`Automatic`（设置页「自动下载更新」开）有新版且能取得 SHA-256 凭据时自动下载→校验→写暂存记录；`Disabled` 不检查、不联网。
  - 完整性：优先 Release asset 元数据 `digest`（`sha256:...`），否则下载同 Release 的 `SHA256SUMS.txt` 解析对应条目；**两者都拿不到 → 拒绝自动下载并显示原因**。流式写 `.part` 边写边算 SHA-256；上限 128 MiB（同时校验资产元数据 size、Content-Length、流式字节数）；超时 600 s；最多 5 次重定向。校验通过 → rename + 写 `staged.json`（`verified=true`）；不符 → 隔离为 `<asset>.sha256-mismatch-<ms>`，不写 `staged.json`，期望/实际摘要与隔离路径写入 `download_error` 与日志。
  - 暂存位置：应用数据目录 `updates\<version>\`（默认 `%LOCALAPPDATA%\Zen\updates\vX.Y.Z\`；`ZEN_PLUS_DATA_DIR` 可覆盖）；`coalesce_check` 单飞锁 + 60 s 短窗合并（GUI 启动检查与 zen-net 定时检查同时到点只发一轮请求、只下载一次）；设置页切到「开」时 `ensure_update_scheduler()` 并立即查一次。
  - **不自动安装**：不替换运行中的 exe、不重启、不建计划任务/启动项；GUI 明示「不会自动安装或替换正在运行的 exe（自动替换/重启未实现）」。未做代码签名验证、增量更新、回滚旧版本；暂存不自动清理；`manifestUrl` 自定义源不自动下载。
  - **默认行为变化（产品确认后合入，如实披露）**：默认策略仍为 `Prompt`，但启动约 10 s 后会在后台 GET GitHub Releases API（旧版 `manifestUrl` 为空时不联网）；离线/被墙/限流会以红色 Error toast 呈现失败原因（不静默）；更新 HTTP **不走系统代理/环境变量/应用上游代理**（代理用户可能无法更新）；重定向允许 https→http 且任意主机（仅暂存不自动安装，SHA 凭据与资产同源时完整性保证被削弱）；无 x64 资产时回退选任意非校验 `.exe`（可能选到 arm64）；预发布版本比较忽略 `-`/`+` 后缀（`0.4.0-rc.1 == 0.4.0`；默认 `/releases/latest` 不受影响）。未对真实 GitHub 资产做端到端下载/安装实测（测试为本地 `TcpListener` mock HTTP，离线可复跑）；真实 GUI 启动 toast/按钮全链路未验证。
- **被拦不透明 HEAD 探测传输层断开（m00900）**（`cand/head-abort-20261217@7645bb9`：`crates/zen-net/src/proxy/{mitm.rs,server.rs}` + `tests/proxy_smoke_test.rs`，3 文件 +345/−26）：
  - 触发条件（同时满足）：`method == HEAD` 且 `Sec-Fetch-Mode == "no-cors"`（不透明 HEAD 探测）；h1 为**本连接首请求**、h2 恒 true；上游响应 `204` 且带 `BlockedByFilter`（由 `block_response` 插入）→ 不向客户端写 204 响应头/体，直接在传输层断开（h1 关闭连接；h2 reset 流）。普通 GET/POST 被拦仍为 204；源站 204（非 `BlockedByFilter`）不误伤；仅 h1/明文路径在 `mitm.rs`/`server.rs` 统一判定点处理。
  - 测试：新增 6 个单测（`head_abort_tests`）+ 2 个集成测试（`blocked_head_is_aborted_plain_http`、`blocked_head_aborts_only_opaque_first_request`）；移植自测 `zen-net --lib` 304/0/2、`proxy_smoke_test` 3、`mitm_alpn_test` 13，EXIT=0；明文 h1 回环 7 场景探针 PASS。
  - **已知取舍与风险（如实）**：h1 只在连接**首请求**可断——复用连接上的后续不透明 HEAD 仍回 204（若测试站复用已预热连接，可能判“未拦截”假阴性；在不破坏前序响应/保真前提下的取舍）；**通用站点行为变化**：任意被拦 URL 的 `no-cors` HEAD 且为新连接首请求（h2 为任意流）由 204 变为网络错误，未限制 `Sec-Fetch-Dest`（`document` 等也断）；`Sec-Fetch-Mode` 值大小写敏感（`No-Cors` 仍 204）、缺失/非 `no-cors` 或 `same-origin` 仍 204。MITM 与 h2 的阻塞 HEAD 未做运行时探针（按代码路径 + vendored hyper 源码静态论证）；未做真机 Chrome（明文 + HTTPS/MITM，h1 fresh/reused 与 h2）blocked 判定复测。**独立 S4（s4-reqp，`HEAD_ABORT_S4_INDEPENDENT.md`，15:30）：PASS-WITH-RISK / 0 blocker**；复跑 304/0/2、proxy_smoke 3、mitm_alpn 13、h2 2+1 一致；13 CASE 探针 `PROBE=PASS`（含第二个新连接、keep-alive fresh HEAD、document dest、大小写变体、same-origin）；合入条件为 release notes 披露上述取舍与通用 HEAD 行为变化、真机 Chrome/MITM/h2 列为已知未测（本 Release 说明已披露）。
- **文档修复与口径校正**（`docs/v0.4.0-fixes@3455b7f`，5 文件 +221/−25）：修正 v0.3.0 发布事实（发布提交 `b5e8464`、v0.2.0 tag `5685080`/父 `333b6e5`、`b937747` 非发布提交、`RuleTail` 布局表述、README Release 行 `0.2.0→0.3.0`、自更新/语言现状措辞）；`docs/COMPARISON_ZENDESKTOP.md`（2026-12-18 更名前为旧对比文档）新增「v0.3.0 最新口径 §0」并把 T1/F 内容降级为历史；`docs/ARCHITECTURE.md` 头与 CLI 补 `--autostart`；新增 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)（未合入/待裁决台账）；v0.3.0 Release notes 中 E1 表述与 load-opt 提交号（应为 `opt/load-20261217@fbe7a65`）的勘误记入本文件「勘误（v0.3.0 发布后补记）」节（已发布 Release 正文为不可变历史，不改）。
- **版本**：`Cargo.toml` `[workspace.package] version` 0.3.0 → **0.4.0**；`Cargo.lock` 5 个 `zen-*` 包同步；`--version` → `zen-plus-rs 0.4.0`。发布提交为 `v0.4.0` tag 所指提交（`release/v0.4.0` → `master`，tag `v0.4.0`；master/Release 同指向）；发布前 `release/v0.4.0` 合并顺序：`feat/i18n-full-20261217` → `cand/selfupdate-v0.4.0-20261217` → `cand/head-abort-20261217` → `docs/v0.4.0-fixes`（i18n 与 selfupdate 在 `zen-gui/src/{app.rs,ui/settings.rs}` 的 2 处冲突/自动合并已逐处合并：保留 i18n 的 12 语种文案与 `t/trf!` 回退 + selfupdate 的 `has_failure()`/暂存/下载失败状态/后台逻辑；`ui/mod.rs::update_status_text` 的非中文文案补入暂存/下载失败/自动下载状态；未丢失任一边）。

### 验证摘要（本轮合并树，release 配置）

- 合并：4 分支按序 `merge --no-ff`；仅 `zen-gui/src/app.rs`、`zen-gui/src/ui/settings.rs` 2 处内容冲突（保留 i18n 12 语种文案/`t`/`trf!` 回退 + selfupdate `has_failure()`/暂存/下载失败状态/后台逻辑）+ `zen-gui/src/ui/mod.rs` 1 处状态文案合并（非中文补暂存/失败/自动下载状态）；`git diff --check` 通过。最终 HEAD 另含 i18n 第二轮 `4575418` cherry-pick（自动合并无冲突，8 文件 +258/−75）、`30dd782`（版本 0.4.0 + 发布文档）与最终数字核定提交。
- `cargo check --workspace --tests`：**EXIT=0**（合并树 80.8 s；最终 HEAD 增量复跑 4 s EXIT=0；隔离 target `E:\zen-target-release-v0.4.0`）。测试（均 release、同一 target；日志 `final\release_v0.4.0\logs\`）：最终 HEAD 复跑 `-p zen-gui` **136 passed / 0 failed**（2 个 test-result：130+6；67.7 s，`logs\final_gui_test.log`；`4575418` 第二轮后，含 `i18n` 模块扩展测试；第一轮 `5cd3cb3` 自测为 127+6）；合并树跑其余步骤：`-p zen-core --lib update` **21 passed / 0 failed**（33.7 s）；`-p zen-net --lib selfupdate` **17 passed / 0 failed**（84.6 s）；`--test update_check_config` **6 passed / 0 failed**（26.0 s）；`-p zen-net --lib` **321 passed / 0 failed / 2 ignored**（8.7 s；其中 `head_abort_tests` 6/6）；`--test proxy_smoke_test` **3 passed / 0 failed**（28.2 s）；`--test mitm_alpn_test` **13 passed / 0 failed**（33.7 s）；`cargo check --workspace --tests` EXIT=0（80.8 s）；`ALL_OK=True`（`logs\validation_runner.out.txt`）。**未跑**：`build.ps1 test --workspace` 全量 workspace（约 10 分钟，时间窗不足）、zen-filter real-rules 集成/E2E、33k parity、ABBA/内存——v0.4.0 未改规则引擎/判定，沿用 v0.3.0 口径，不冒充本轮实测。
- 冒烟：`--version` → `zen-plus-rs 0.4.0`（EXIT 0）；`--help` EXIT 0；未知参数 EXIT 2；见下"升级与回退"与 README 状态表。
- 未重跑（沿用 v0.3.0 口径与既有报告，不冒充本轮实测）：33k 语料判定对拍、ABBA、内存、真实浏览器整轮、八项验收、soak、87 万规则 24h、真实 GUI 交互/截图。v0.4.0 未合入任何引擎/规则改动，判定基线口径同 v0.3.0（32B 后 235.72 B/规则、full_x 70.19 µs 等仍为 v0.3.0 实测锚点；不含本轮重测）。

### 未合入 / 未做（如实）

- **未合入（待用户裁决/已否决，全部列于 [`docs/PENDING_DECISIONS.md`](docs/PENDING_DECISIONS.md)）**：`opt/load-20261217@fbe7a65`（load −94.36 ms/−10.26%，但 full_x 均值 +2.77%/p99 +6.39% 未过速度门，待用户拍板）；E1 raw v2 `8ed68ce`（live −33.64 MB，仅 default-off 可选、S4 PASS-WITH-RISK，未合入）与 v3 `3fb6324`（post-warm −30.50 MB，G2 FAIL、G4 R1 未修，不默认合入）；leaf_off `f72c479` 与 P1-a step16 `678022e`（请求延迟回退，否决/不推荐）；B05 `20cab6c`（用户未授权）；tree-alt / raw-alt（仅模型研究、无产品原型）；`opt/buildfreeze-v2`、`opt/domain-index-fbprobe`、`opt/arch-e1`、`parity/zenplus-latest` 等已否决/审计分支。E1 v2/v3、load-opt 的收益/代价与报告锚点见 PENDING_DECISIONS §3–§5。
- **未做**：真实 GUI 截图/像素级复验（i18n 更长文案）；真机 Chrome blocked 判定复测（HEAD-abort）；真实"有更新"Release 的端到端自动下载/升级；`manifestUrl` 旧路径动态 e2e（静态+既有测试）；代码签名/增量更新/回滚；自更新暂存自动清理。
- v0.2.0/v0.3.0 已列未测项继续有效：87 万规则量级 + 24 h 稳态内存/长稳、HTTPS 解密热态、真实浏览器整轮长测（当前树未复跑）、八项验收对象为 12-13 冻结 exe；32B 延迟为放宽窗 preliminary、app 层 OS 内存差在噪声内、≤220 B/规则未达（235.72 B）。

### 已知限制（v0.4.0 新增/延续）

- **自更新只到暂存**：不自动安装/替换/重启；默认 `Prompt` 启动约 10 s 后联网 GET GitHub（离线/被墙/限流错误 toast）；更新 HTTP 不走系统代理/环境变量/应用上游代理；重定向可降级到 http 任意主机；无 x64 资产时回退任意非校验 exe；预发布版本比较忽略后缀；暂存不自动清理；无代码签名验证。
- **i18n**：官方 162 key 之外的移植新增文案 10 语种回退英文、zh-TW 回退简体；外围非界面中文 160 条（64 未接线）不随语言切换（CLI/托盘/字体告警/Mock 错误串）；`zen-net` 原始中文错误串、Windows 本地化错误串仍可能经 toast 显示中文；已知观感问题；未做真实窗口/像素复验。
- **HEAD-abort**：h1 仅连接首请求断，复用连接后续不透明 HEAD 仍 204（可能假阴性）；通用站点任意被拦 URL 的 `no-cors` HEAD（新连接首请求/h2 任意流，含 `Sec-Fetch-Dest=document`）由 204 变为网络错误；`Sec-Fetch-Mode` 大小写敏感；MITM/h2 无运行时探针；真机 Chrome 未复测。
- 沿用 v0.3.0：32B 边界（2 GiB 规则上限、>125 来源 filter spill、1 MiB 级回退仅单测/静态审阅；33k 实测零回退零 spill）；延迟为放宽窗 preliminary；app 层内存差在噪声内（不得宣称省 2.7/6.4 MiB）；其余见 v0.3.0「已知限制」。

### 升级与回退

- 升级：在 [Releases](https://github.com/wlfzsd/ZEN-RS/releases) 下载 `zen-plus-rs-v0.4.0-windows-x64.exe`（用 `SHA256SUMS.txt` 校验）→ 退出正在运行的 ZEN-RS → 用新 exe 替换旧文件（保留旧 exe 备份）→ 启动。**发布时点用户运行中的 v0.3.0 实例（PID 36744，14:07:39 启动）未被触碰/覆盖**；`E:\zen-target\release\zen-plus-rs-v0.3.0.exe` 保持不变。
- 回退：退出新实例，重新打开保留的旧 exe（v0.3.0 资产在 Releases 保留）；配置 / 数据目录 `%AppData%\Zen`、`%LocalAppData%\Zen` 与旧版兼容；`updates\` 暂存目录可留可删，不影响旧版运行。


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
- 文档 / 基准：`docs/COMPARISON_ZENDESKTOP.md`（2026-12-18 更名）更新 T1 口径与独立基准；README 同步。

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
