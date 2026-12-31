# status=active | date=2026-12-31 | verified_at=2026-12-31 15:50 | depends=Cargo.toml#sha256:3f65e41d66bd6812 | supersedes=旧分支未跟踪的 zen-plus-rs/AGENTS.md（v0.4.6 时代素材，版本与缺口清单已过期，不作为依据） | scope=ZEN-RS 协作/发布/版本/产物生成规范（事实真源见文内指针）

# AGENTS.md — ZEN-RS（Rust 项目协作与发布规范）

本文件写给在本仓库工作的所有人（含 AI 代理）。它只写**规则、指针与失效条件**；版本号、文件大小、SHA256、测试数字等事实一律从真源或当次实测报告读取，不抄进本文件。旧分支上的历史 AGENTS.md 与状态清单不是依据。

## 1. 项目定位与事实真源

- ZEN-RS 是 Windows 系统级去广告/隐私代理（Rust，`zen-gui` + `zen-net` + `zen-core`/`zen-rules`/`zen-filter`）；`zen-desktop` 为功能语义上游。
- **指纹方向是「转发保真」**：解密后出站时尽可能保留入站浏览器原始样本的细节（TLS ClientHello、HTTP/2 设置与头序、HTTP/1 原始头字节、WebSocket 原始握手）。不是「把出站统一伪装成某个固定浏览器」；入站没有而代理自造（如无依据的空 `early_data`）、或入站有而代理丢失，都是缺口。内置静态 Chrome TLS 档案不是默认方向。
- **HTTP/3 / QUIC 不在当前 TCP/TLS 中间人路径上**：不因协议存在或「以后可能用到」立项；只有同时满足真实场景流量证据、认证边界清晰、独立真实性基线与隔离落地四项门槛才评估，决策见 `docs/H3_DECISION.md`。
- 事实优先级：本轮实测/代码与配置现值 ＞ 用户本轮明示 ＞ 带 `status=active` 头的文档 ＞ 历史/未跟踪文档/记忆。版本真源是 `Cargo.toml` 的 `[workspace.package] version`；发布流程见 `docs/RELEASE_PROCESS.md`；更新记录见 `CHANGELOG.md`；下载数字以 `README.md` 与固定发布目录的 `RELEASE_NOTES.md`/`SHA256SUMS.txt` 为准。
- 开工前先核对基线：`git status --porcelain`（改动要能逐项解释）、`git describe --tags --always`、`git rev-parse HEAD`、`git log --oneline v<上一个版本>..HEAD`。处于落后分支、实验分支或带未提交脏改动的工作树，不得直接出成品；从最新 `master`/发布 tag 建干净分支或 worktree。
- 构建/测试用 `cargo` 不在默认 PATH 时，走仓内 `build.ps1`（自带 MSVC/SDK 环境与 target 锁），不要手拼链接环境。

## 2. 版本号铁律（用户令）

- 版本号为三段点分整数 `X.Y.Z`。**每次成品发布只把最后一段整数加 1（patch +1，即数值 +0.0.1）**：例如 `0.4.8 → 0.4.9`。不是把版本当小数加 `0.01`，也不擅自升 minor/major。
- 唯一真源：`Cargo.toml` 的 `[workspace.package] version`。各 crate 只写 `version.workspace = true`，不单独改。改后由 cargo 构建自动把 `Cargo.lock` 中 5 个 `zen-*` 包同步为新版本并提交。
- 一版一升：验证件/草稿构建不得占用正式版本号；纯文档修订随 `master` 更新，不升版本、不发新 Release。
- 四者一致才叫发布：`Cargo.toml` 版本 ↔ 程序 `--version` 输出 `zen-plus-rs X.Y.Z` ↔ annotated git tag `vX.Y.Z` ↔ GitHub Release 的 `tag_name`（`vX.Y.Z`）。

## 3. 成品 exe 与发布流程（固定落点与命名）

- 只有验收通过、可交付的二进制才叫**成品**；未按本流程的 exe 只能标「验证件」，放独立证据/临时目录，不得放进发布目录、不得占用正式版名。
- 隔离构建：`CARGO_TARGET_DIR=E:\zen-rs\zen-target-release-v<X.Y.Z>`（ASCII、每版独立，不写共享 target）；在干净工作树执行 `pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 build --release`；产物 `<target>\release\zen-plus-rs.exe`。
- **固定发布目录**：`E:\zen-rs\release-v<X.Y.Z>\`，固定文件名 `zen-plus-rs-v<X.Y.Z>-windows-x64.exe`，复制而非覆盖；同目录必须有：
  - `SHA256SUMS.txt`：一行 `<小写 sha256>  zen-plus-rs-v<X.Y.Z>-windows-x64.exe`；
  - `RELEASE_NOTES.md`：版本、tag、发布提交全 SHA、exe 名与字节数、SHA256、更新内容、验证摘要、已知限制、升级/回退说明、明确未替换运行中旧进程；
  - `download_check\zen-plus-rs-v<X.Y.Z>-windows-x64.exe`（推送 GitHub Release 后下载回来重算 SHA256 的副本；未推送则注明未做）。
- 旧 `E:\zen-rs\release-v*` 目录、用户运行中的 exe 及其所在目录：**不覆盖、不删除、不结束进程**。`scripts/release.ps1` 是旧式本地覆盖部署，不用于 GitHub 发布。
- 冒烟（不启动常驻 GUI）：`--version` 输出 `zen-plus-rs X.Y.Z` 且退出码 0；`--help` 退出码 0；未知参数退出码 2。
- 文档同步：`CHANGELOG.md` 顶部加 `## vX.Y.Z — YYYY-MM-DD` 节并刷新文件头的 `verified_at`/`depends`；`README.md` 中文下载块与英文块同步到同一版本、同一实测字节数/SHA256（数字未实测前先留占位，不得编造）；`RELEASE_NOTES.md` 与 Release 说明同源。
- 提交/发布：`git add` 逐项列明文件，禁 `git add -A`；本仓库 `.git/info/exclude` 的 `/*` 会忽略新根文件，`AGENTS.md` 首次入库需 `git add -f AGENTS.md`。发布提交与 annotated tag `vX.Y.Z` 必须落到 `master` 指向的提交；只推 `master` 与 `refs/tags/vX.Y.Z`，不推临时工作分支。
- 推 GitHub 必须整套执行 `docs/RELEASE_PROCESS.md`：版本三处一致 + 创建 published（非 draft/prerelease）GitHub Release + 上传成品 exe 与 `SHA256SUMS.txt` 两个资产 + Release 说明含更新内容/资产大小/SHA256/升级回退/已知限制/发布 commit + 推送后 `git ls-remote` 与下载回算校验。凭据只在内存/环境变量，绝不写入日志、报告、命令行或提交。若未获授权、无凭据或网络不允许：只完成本地成品与固定目录产物，**不 push、不建半成品 Release**，如实记录。
- 发布后核对：三处版本一致、资产 2 个且大小/digest 匹配、下载件 SHA256 与本地一致、`--version` 正确、旧版运行中 exe 哈希未变、本地 `master`/tag 与远端一致。
- **压力测试（用户令，2026-12-31 补充）**：成品交付前（或发布收口发现漏跑时立即补跑）必须按项目专用压力测试流程做隔离长稳实测，不得用单测、构建冒烟或旧版本历史结果代替。装置沿用项目最新一轮专用长稳流程（2026-12-13 同款装置，历史报告只参考方法、不引用旧版本数值：30 分钟轻载长稳，3,144 条规则沙箱、直连无上游、每 2 秒一请求、每 30 秒采内存/句柄/线程、末了 `EmptyWorkingSet` 反证）；启动必须带 `--headless --debug-instance --data-dir <隔离>\data --ca-dir <隔离>\ca --port <约定测试端口>`，脚本与原始 CSV/JSON/日志放独立任务临时目录，绝不干扰主实例。判据与原始数值以当轮报告为准；单项未过必须如实写 `FAIL` 或明确未过项，并做复跑/对照定界，不得只报成功项。交付报告统一写叶子页 `E:\zen-rs\reports\leaf\STRESS_VERIFY_v<X.Y.Z>_<YYYYMMDD>.md`；纯文档补记不升版本，发现产品缺陷才按修复/复验/新 patch 版本流程处理。

## 4. 文档、叶子页与生成产物规范（用户令：同类目、同文件名格式）

- **两类文档，不混放**：
  - **长期规范/台账** → 仓库内 `docs/<主题>.md`（文件名无日期后缀、随仓库跟踪）。新建或修改须首行头契约：`# status=active|superseded|oneoff | date=YYYY-MM-DD | verified_at=YYYY-MM-DD HH:MM | depends=<路径>#sha256:<前缀> | supersedes= | scope=...`；论述代码/配置的 `depends` 必填，上游文件改动后刷新 `verified_at`/`depends`，否则自动降级为线索。历史文档不批量改文件名；旧分支未跟踪的散落文档不作为真源。
  - **生成的叶子页 / 一次性报告（交付给用户的成品报告）** → 统一唯一类目 `E:\zen-rs\reports\leaf\`，扁平存放，不再散落到仓库根、旧 `docs\`、`fp-audit-*`、`release-*` 或临时目录。
- **叶子页统一文件名**：`<主题>_<YYYYMMDD>.md`。`<主题>` 用 ASCII 大写字母、数字、点、连字符（可含版本号，如 `RELEASE_VERIFY_v0.4.9_20261231.md`、`FINGERPRINT_AUDIT_20261229.md`）；`<YYYYMMDD>` 为生成日期；不得用中文名、空格或随心所欲后缀。首行同样写头契约，`status=oneoff`（或 `active` 若为持续引用的结论）。
- 叶子页正文写结论、证据锚点（`文件:行号`/命令/日志摘要）与边界；原始日志、探针、脚本、备份、中间草稿不属于叶子页，放独立任务临时目录 `E:\zen-rs\tmp\<任务>\` 或用户/派单指定目录（例如中文工作区的 `测试临时\<任务>\`），文件名保持同前缀风格（如 `build_v049_release.log`、`v_verify_independent.md`）。
- `E:\zen-rs\release-v<X.Y.Z>\` 下的 `RELEASE_NOTES.md`/`SHA256SUMS.txt` 是固定发布资产，按第 3 节命名，不属于叶子页，不搬进 `reports\leaf\`。
- E 盘根只保留 `E:\zen-rs`；新脚本/文档/测试/证据写 `E:\zen-rs\...` 纯 ASCII 全路径；不在 `E:\` 根新建项目目录。
- 新增可复用脚本必须带文件头 `# theme=<主题> status=active|oneoff date=YYYY-MM-DD`，并登记调用方式；一次性脚本进任务临时目录。高频日志/缓存放脚本所在目录或任务目录，禁止写 `%TEMP%`/`%LOCALAPPDATA%`/`%APPDATA%`/`~/.cache` 等系统用户缓存（用户明示交付物除外）。

## 5. 隔离测试与系统安全红线

- 任何会改系统代理/PAC、根证书、开机自启、环境变量的测试，必须 `try { … } finally { 按改前快照逐值还原 }` 并回读断言与改前相等；有强杀风险时先把 `before_*.json` 与整键导出落盘。
- 测试必须用隔离实例与新文件名 exe，绝不干扰/结束/抢焦点用户正在运行的主实例。无界面隔离验证推荐：`<验证exe> --headless --debug-instance --data-dir <隔离>\data --ca-dir <隔离>\ca --port 0`（必须同时隔离 `--ca-dir`；`--data-dir` 不改变共享 CA 路径）。不要用 `--debug-instance --start` 或 `--hidden` 做无副作用测试：它们会写 HKCU PAC/系统代理。停止用同 exe `--quit --data-dir <同目录>` 或只按自己记录的 PID 精准结束。
- 沙箱/测试 CA 绝不 `--install-ca` 进用户根库；确有装库用例必须 `finally { --uninstall-ca }` 并断言根库回到基线、跑 `scripts\cert_audit.ps1` 得 `CERT_AUDIT=PASS`。
- 禁止用合成鼠标点击验证界面（非前台窗口的 `SetCursorPos`/`mouse_event`/`SendInput` 不可信）；能用 CLI 一律 CLI；确需点击先确认目标窗口是前台，否则交用户手点并说明看哪里。
- PowerShell 自定义变量禁用自动变量名（`$pid/$host/$error/$input/$args/$psitem/$home/$matches/$this` 等，赋值会静默失效）；路径/进程用业务前缀名（`$zenPid`、`$cargoBin`）。任何写盘/复制前先回显解析后的绝对路径并核对。
- 删除/清空走可恢复通道（`trash` 工具或项目回收目录并留痕）；无备份的不可逆删除、`git clean`、`git reset --hard`、`git checkout -- .` 禁止。失败/未验不得用回滚冒充交付。

## 6. 代码与复验红线（指纹/代理线）

- 改行为前先备份到任务临时目录并核对哈希；按方案最小改动；失败或未验保留现场和证据，在隔离环境继续修，不自动回滚。
- 指纹保真优先：出站 ClientHello 逐项镜像入站样本（扩展顺序/长度/ECH-GREASE 保形/ALPS/密钥共享等）；不得因重试降级指纹；重试重拨用同款镜像结构并强制完整握手，不得再次消耗源站票据。
- 入站未提供的能力不由代理凭空报价：入站 rustls 不接受 early_data 时，出站恢复握手绝不添加空 `early_data(0x002a)`；源站任何 `early_data` 接受应答按协议错误处理。真实 ECH 仍是边界（仅 GREASE 保形）；透传/排除 MITM 的边界须如实写。
- 会话恢复遇 HelloRetryRequest：同一连接构造 CH2，按 RFC 8446 重算 PSK binder（`message_hash(CH1) || HRR || Truncate(CH2)`），保留同哈希 PSK、不带 `early_data`、只发所要求单组 `key_share`、cookie 只一层长度前缀、CH2 记录版本 `0x0303`；哈希不一致才放弃 PSK 走完整 CH2。票据缓存键含主机名（小写）+端口+ALPN，单次使用，取出即删。
- TLS 1.3 KeyUpdate：收到 `update_requested` 必须在下一批应用数据前用旧写密钥回 `update_not_requested` 再轮换写方向；只读方向按每条 KeyUpdate 推进接收密钥；`request_update` 仅允许 0/1，其余协议错误；只更新读方向是实现缺口。
- `supported_groups` 是入站浏览器指纹的一部分：出站扩展的原始列表与顺序必须逐字节保留（含当前不能协商的 P-521、FFDHE 等）；只能裁剪本端自造 `key_share` 的生成清单，不得用「本端支持范围」改写入站广告。
- 行为改动必须带单测（含反例/边界）与完整验证记录；`tls_mimic` 等模块测试通过不等于真机通过；真机结论必须给命令、样本数、日志行或哈希。已知基线失败（如 `app::reload_tests::start_after_stop_reuses_engine_when_inputs_unchanged`，自 v0.4.3 起既有）不得冒充本次引入，也不在本轮顺手修。
- `third_party/` 是生产依赖的 vendored 补丁（`h2-0.4.21`、`hyper-1.13.1` 等），不要随手改/删；改动须单列来源与验证。

## 7. 子代理协作（用户令）

- 同一问题/子系统复用常驻 owner 代理，不反复新建丢上下文；新任务优先续跑原 owner。
- 最多 5 个并发子代理；每结束一个评估剩余工作并及时补位。派单必须写清：验收口径（可量化）、禁改范围、交付文件路径、负责写入的文件；同一文件同一时刻只允许一个写者。
- 主线程对子代理产物负责：收齐报告、核对事实/行号/测试输出，再写进最终答复与发布文档。

## 8. 修订与失效

- 本文件随项目演进更新；`depends` 指向的 `Cargo.toml` 哈希在版本号变化后自然失配，每版发布时刷新 `verified_at`/`depends` 并复核条款。
- 旧分支历史 AGENTS.md 中的版本号、缺口清单、release 示例已过期，只作素材；与本文件冲突时以本文件 + 当前代码/发布流程为准。
