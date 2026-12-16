# status=active | date=2026-12-17 | verified_at=2026-12-17 | depends=crates/zen-core/src/update.rs#sha256:4d4d1f6c541b847a | supersedes= | scope=自更新：GitHub Releases 检查 + Automatic 自动下载 + SHA-256 校验 + 暂存

# 自更新（检查 / 自动下载 / 校验 / 暂存）

本文件只记口径与边界，具体常量/签名/行号以代码当前值为准（真源：`crates/zen-core/src/update.rs`、`crates/zen-net/src/selfupdate.rs`、`crates/zen-net/src/app.rs`、`crates/zen-gui/src/ui/settings.rs`）。

## 现在能做什么（2026-12-17 起）

- **默认更新源**：`update.manifestUrl` 为空（默认，GUI 无入口）时查 `wlfzsd/ZEN-RS` 的 GitHub Releases 最新正式版 API
  （`https://api.github.com/repos/wlfzsd/ZEN-RS/releases/latest`，带 `Accept: application/vnd.github+json`、
  `X-GitHub-Api-Version: 2022-11-28`、清晰 `User-Agent: Zen/<version> (zen-plus-rs self-update; ...)`、30s API 超时、2 MiB 响应上限）。
- **`update.manifestUrl` 非空**：保留原 Go 式 manifest 只读检查（兼容已有配置/测试）；该路径**不下载**。
- **策略语义**（`UpdatePolicy` 三态不变）：
  - `Automatic`（设置页「自动下载更新」开）：启动/定时检查；有新版且能拿到 SHA-256 凭据时，**自动下载→校验→写暂存记录**；
  - `Prompt`（默认）：只检查并报告有新版，**不下载**（也不取 SHA256SUMS）；
  - `Disabled`：不检查、不联网。
- **解析**：`tag_name` → 版本（`v` 前缀归一，复用 `compare_versions`）；`body` → 更新说明；资产选 `*windows*x64*.exe`
  （排除校验/签名文件）；完整性凭据优先 Release asset 元数据 `digest`（`sha256:...`），否则下载同 Release 的
  `SHA256SUMS.txt` 解析对应 exe 的 sha256；**两者都拿不到 → 拒绝自动下载并显示原因**（绝不做无校验下载）。
- **下载与校验**：流式写 `.part` + 边写边算 SHA-256；上限 128 MiB（同时检查资产元数据 `size`、`Content-Length` 与流式字节数）；
  超时 600s；跟随最多 5 次 302（GitHub 资产会跳到 `objects.githubusercontent.com`）。
  - 通过：rename 成正式文件名 → 写 `staged.json`（version / asset_name / asset_url / sha256 / size / path / release_url / source / verified=true / downloaded_at_ms）
    → `UpdateCheck.staged` 有值，界面显示「已下载并校验 SHA-256，暂存路径：…；尚未安装」。
  - 不符：未通过文件隔离为 `<asset>.sha256-mismatch-<ms>`（可恢复、不运行、不写 `staged.json`），并把期望/实际摘要与隔离路径写入 `download_error` 与日志。
- **错误可见**：网络失败/超时/限流（403/429）/404（未发布）/无适用资产/无摘要/SHA 不符/磁盘失败都落日志原文并显示失败原因；
  无新版显示「已是最新版本」；`Disabled` 显示「更新检查已关闭」。
- **暂存位置**：应用数据目录下 `updates\<version>\`（默认 `%LOCALAPPDATA%\Zen\updates\vX.Y.Z\`；`ZEN_PLUS_DATA_DIR` 可覆盖数据根）；
  不写 `%TEMP%`、不写仓库/工作目录。
- **并发去重**：`coalesce_check` 单飞锁 + 60s 短窗合并（仅合并成功结果，且自动下载口径必须一致）；GUI 启动检查与 zen-net
  定时检查同时到点也只发一轮请求、只下载一次。GUI 设置页把开关切到「开」时会 `ensure_update_scheduler()` 并立即触发一次检查。
- **隐私**：只对公开的 `api.github.com` / `github.com` / 资产重定向主机发 GET；不发送本机配置、统计或标识信息；不带 Cookie/Token。

## 明确未做（不要宣称已完成）

- **不自动替换运行中的 exe、不重启进程、不建计划任务/启动项**：暂存 ≠ 已安装。界面固定显示「不会自动安装或替换正在运行的 exe（自动替换/重启未实现）」。
- 不做代码签名验证/增量更新/回滚旧版本；`manifestUrl` 自定义源不自动下载。
- 暂存不自动清理（同版本重复检查：若 `Automatic` 再次通过网络检查会重新下载覆盖，未做“已有 verified staged 则复用”的短路——可选优化）。
- 未对真实 GitHub 资产做端到端下载安装实测；测试均为本地 `TcpListener` mock HTTP（离线、可复跑）。

## 测试（离线 mock）

- `crates/zen-core/src/update.rs` 单测：`cargo test -p zen-core --lib update`（GitHub JSON/`v` 前缀比较/资产选择/SHA256SUMS 解析/digest 优先/暂存记录/路径穿越/状态文案/策略）。
- `crates/zen-net/src/selfupdate.rs` 测试：`cargo test -p zen-net --lib selfupdate`（Automatic 经 digest 下载校验暂存、Prompt 不下载、Disabled 零请求、SHA256SUMS 回退、digest 优先、SHA 不符隔离、无凭据拒绝、404/限流/超时/连接失败、超大资产元数据与流式上限、磁盘失败、单飞+合并、失败不缓存）。
- 测试临时目录在 `CARGO_TARGET_DIR/test-tmp/` 下（不写仓库/TEMP/用户目录）。

## 与 v0.2.0 Release 的匹配

已发布 `https://github.com/wlfzsd/ZEN-RS/releases/tag/v0.2.0`（tag `v0.2.0`，非 draft/pre-release）：
- 资产 `zen-plus-rs-v0.2.0-windows-x64.exe`，20,359,680 字节，`digest=sha256:3aa8af1dd415915bb55d6e731fc0886bfb1a00b251fa73f7bbe190096ad8bb97`；
- 资产 `SHA256SUMS.txt` 内同摘要 → 命名匹配 `*windows*x64*.exe`，digest 路径可用。
- 只做了只读 GitHub API 探测；本轮未在真实 GUI 中触发下载/替换。

## 合并提示

分支 `feat/github-selfupdate`（基于 master `437cd8b`，不 push/不 merge/不改版本）；`git diff --stat` 见实施报告。
