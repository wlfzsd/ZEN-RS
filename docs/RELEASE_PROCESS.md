# status=active | date=2026-12-17 | verified_at=2026-12-17 01:05 | depends=build.ps1#sha256:efff60af251f5aea | supersedes= | scope=ZEN-RS 发布流程（长期规则 + 本仓具体命令；不含任何 token）

# 发布流程（RELEASE_PROCESS）

本文件是 ZEN-RS 的**长期发布规则**与操作手册。仓库：`wlfzsd/ZEN-RS`（公开，默认分支 `master`），发布页：`https://github.com/wlfzsd/ZEN-RS/releases`。

## 0. 长期规则（每次更新 GitHub 必须同时满足，缺一不算完成）

**今后每次更新 GitHub（push `master`）必须同时：**

1. **版本号三处一致**：`Cargo.toml` 的 `[workspace.package] version` ↔ git tag `vX.Y.Z` ↔ GitHub Release 的 `tag_name`。禁止只推代码不升版本、只打 tag 不建 Release。
2. **给该版本创建 GitHub Release**（`tag_name = vX.Y.Z`，published，非草稿）。
3. **上传该版本最新成品 exe 到 Release assets**，并同时上传 `SHA256SUMS.txt`（`<sha256>  <文件名>` 两空格格式）。
4. **Release 说明写清**：更新内容（中文、简明完整，不夸大、不把未验证项写成已完成）、资产名与大小、SHA256、升级 / 回退方式、已知限制。
5. **推送前确认用户运行中的 exe 不被覆盖**：构建 / 复制一律用新文件名；不覆盖、不 kill、不修改用户正在运行的 exe 或其所在目录里的旧文件；构建用隔离 target（`E:\zen-target-release-v<X.Y.Z>`），不写共享 `target`。

补充口径：

- 版本号只由 `Cargo.toml` 决定：各 crate 均 `version.workspace = true`；`zen_core::constants::VERSION = env!("CARGO_PKG_VERSION")`（`crates/zen-core/src/lib.rs`），`--version` 打印 `zen-plus-rs <VERSION>`；`Cargo.lock` 由 cargo 构建时自动同步（提交它）。
- 只推 `master` 与该版本 tag；**不推任何其它分支**。工作树必须干净、commit 已在本地 master。
- 凭据只在内存 / 环境变量：任何输出、日志、报告、命令行参数、提交都不得出现 token 明文；不改 remote URL / 全局 git 配置。
- 发布后核对：`git ls-remote`、API `GET /releases`、下载已上传 exe 重算 sha256 与本地一致、`SHA256SUMS.txt` 内容与本地一致。
- 未授权项（如 B05）不得随版本夹带：发布前 `git log` / `git diff --stat` 核对范围。
- 每次发布同步更新 `CHANGELOG.md`（顶部加节）、`README.md`（Releases 下载指引 + "状态与验证"的 Release 行）、本文件无需改（除非流程本身变化）。

## 1. 版本 bump（唯一真源）

```powershell
$wt = '<发布 worktree>\worktrees\zen-rs-final-master'   # master 分支、clean
git -C $wt status --short; git -C $wt rev-parse HEAD
# 编辑 $wt\Cargo.toml：[workspace.package] version = "X.Y.Z"（从旧值改新值）
# 备份：copy Cargo.toml / Cargo.lock / README.md 到 final\release_v<X.Y.Z>\backup\*.orig 并记 sha256
```

## 2. 隔离构建

```powershell
$env:CARGO_TARGET_DIR = 'E:\zen-target-release-v<X.Y.Z>'   # 独立 target：先 Test-Path 确认不存在或为旧构建专用
Set-Location $wt
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build.ps1 build --release *> <release_dir>\logs\build.log
# 记录退出码 / 耗时；产物：E:\zen-target-release-v<X.Y.Z>\release\zen-plus-rs.exe
# 说明：本机工作区路径含中文，必须走 build.ps1（导入 MSVC/SDK + rust-lld）；不要直接 cargo build。
```

## 3. 产物、校验与冒烟

```powershell
$rel = '<...>\final\release_v<X.Y.Z>'
Copy-Item 'E:\zen-target-release-v<X.Y.Z>\release\zen-plus-rs.exe' "$rel\zen-plus-rs-v<X.Y.Z>-windows-x64.exe"
Copy-Item 'E:\zen-target-release-v<X.Y.Z>\release\zen-plus-rs.exe' 'E:\zen-target\release\zen-plus-rs-v<X.Y.Z>.exe'   # 新文件名测试副本；不覆盖旧 exe / 运行中文件
$h = (Get-FileHash -Algorithm SHA256 "$rel\zen-plus-rs-v<X.Y.Z>-windows-x64.exe").Hash.ToLower()
"$h  zen-plus-rs-v<X.Y.Z>-windows-x64.exe" | Set-Content "$rel\SHA256SUMS.txt" -Encoding ASCII
# 冒烟（Start-Process -Wait 捕获 stdout/stderr/ExitCode，不启动 GUI 常驻）：
#   --version  → 期望 "zen-plus-rs X.Y.Z"，退出码 0
#   --help     → 退出码 0
#   未知参数   → 退出码 2（用法报错）
```

## 4. 文档

- `CHANGELOG.md`：顶部加 `## vX.Y.Z — YYYY-MM-DD`，写清更新内容 / 未合入未做 / 验证摘要 / 已知限制 / 升级回退；数字引用实测报告；不写未验证项为已完成。
- `README.md`：Releases 下载指引（资产名、大小、SHA256、安装/替换/回退）；"状态与验证"的 Release 构建行改为本次实测；已知限制保留（含"自更新未接入"现状）。
- 不提交二进制；不新建 `.github` workflow（当前为手动发布）。

## 5. 提交、标签、推送

```powershell
# 明确文件（禁止 add -A）：
# 注意：本仓 `.git/info/exclude` 用 `/*` 与 `/docs/*` 把根目录 / docs 的未跟踪文件挡在外面，
# 首次新增 CHANGELOG.md / docs/RELEASE_PROCESS.md 必须 `git add -f`；已被跟踪后正常 add 即可。
git -C $wt add Cargo.toml Cargo.lock README.md
git -C $wt add -f CHANGELOG.md docs/RELEASE_PROCESS.md
git -C $wt commit -m "release: vX.Y.Z"
git -C $wt tag -a vX.Y.Z -m "ZEN-RS vX.Y.Z"
$env:GCM_INTERACTIVE = 'never'
git -C $wt -c credential.https://github.com.helper= -c credential.https://github.com.helper=manager push origin master refs/tags/vX.Y.Z
# 核对（annotated tag 解引用要与本地一致）：
git -C $wt ls-remote origin refs/heads/master refs/tags/vX.Y.Z 'refs/tags/vX.Y.Z^{}'
git -C $wt rev-parse HEAD; git -C $wt rev-parse "vX.Y.Z^{}"
```

- 若默认凭据助手缺失（历史问题：指向不存在的 `gh.exe`），用进程内 `-c` 覆盖 GCM（如上）；**不改 remote URL、不改全局 git 配置**。
- 只推 `master` + `refs/tags/vX.Y.Z`，不推其它分支。

## 6. GitHub Release（REST API）

取 token（`git credential fill`，走 GCM 覆盖；只在内存 / 环境变量，不打印）：

```powershell
$env:GCM_INTERACTIVE = 'never'
$cred = "protocol=https`nhost=github.com`n`n" | git -c credential.https://github.com.helper= -c credential.https://github.com.helper=manager credential fill 2>&1 | Out-String
$lines = $cred -split '\r?\n'
$tok = ((($lines | Where-Object { $_ -like 'pass*' }) -split '=', 2)[1]).Trim()   # 40 位；禁止写入文件/日志/命令行参数
$H = @{ Authorization = "Bearer $tok"; 'User-Agent' = 'zen-rs-release'; 'Accept' = 'application/vnd.github+json' }
$api = 'https://api.github.com/repos/wlfzsd/ZEN-RS'
```

创建 Release（body 用 UTF-8 字节发送，避免中文乱码）：

```powershell
$payload = @{ tag_name = 'vX.Y.Z'; name = 'ZEN-RS vX.Y.Z'; body = $bodyMd; draft = $false; prerelease = $false } | ConvertTo-Json -Depth 4
$bytes = [Text.Encoding]::UTF8.GetBytes($payload)
$relObj = Invoke-RestMethod -Method Post -Uri "$api/releases" -Headers $H -ContentType 'application/json; charset=utf-8' -Body $bytes
$upload = $relObj.upload_url -replace '\{\?name,label\}$', ''
```

上传资产（二进制流 + 正确 Content-Type；逐字节一致）：

```powershell
foreach ($f in @("$rel\zen-plus-rs-vX.Y.Z-windows-x64.exe", "$rel\SHA256SUMS.txt")) {
  $nm = [Uri]::EscapeDataString((Split-Path $f -Leaf))
  $a = Invoke-RestMethod -Method Post -Uri "$upload`?name=$nm" -Headers $H -ContentType 'application/octet-stream' -InFile $f
  "asset id=$($a.id) name=$($a.name) size=$($a.size) state=$($a.state) digest=$($a.digest)"
}
```

核对：

```powershell
$r = Invoke-RestMethod -Uri "$api/releases/tags/vX.Y.Z" -Headers $H     # html_url / id / assets[].id,size,digest
$list = Invoke-RestMethod -Uri "$api/releases" -Headers $H                # 列表中应出现 vX.Y.Z
# 下载已上传的 exe 到本目录临时子目录，重算 sha256 与本地一致：
Invoke-WebRequest -Uri $r.assets[0].browser_download_url -Headers $H -OutFile "$rel\download_check\zen-plus-rs-vX.Y.Z-windows-x64.exe"
(Get-FileHash -Algorithm SHA256 "$rel\download_check\...").Hash.ToLower()   # 与本地 $h 相同
```

- API 失败重试 ≤3；权限不足 / 网络失败如实记录并保留已完成部分（已 push 的 commit/tag 不回滚）。
- Release body 必须包含：更新内容、资产名 + 大小 + SHA256、测试摘要、已知限制、升级 / 回退方式、发布 commit。

## 7. 升级 / 回退（写进 Release 说明与 README）

- 升级：下载 `zen-plus-rs-vX.Y.Z-windows-x64.exe` → 校验 SHA256 → **退出正在运行的 ZEN-RS** → 用新 exe 替换旧文件（建议保留旧 exe 改名备份）→ 启动。
- 回退：退出新实例，重新打开旧 exe；配置 / 数据目录 `%AppData%\Zen`、`%LocalAppData%\Zen` 各版本兼容。
- 若用户正在运行某个 exe：发布流程本身不替换它、不结束它；只写新文件名副本。

## 8. 发布后清单（checklist）

- [ ] `git ls-remote origin refs/heads/master` == 本地 `HEAD`；`refs/tags/vX.Y.Z^{}` == 本地 `vX.Y.Z^{}`
- [ ] Release 为 published，tag 存在，资产 2 个（exe + `SHA256SUMS.txt`）状态 uploaded
- [ ] API 资产 `size` / `digest` 与本地一致；下载重算 sha256 一致
- [ ] `GET /releases` 列表中出现该版本
- [ ] `--version` 输出 `zen-plus-rs X.Y.Z`
- [ ] CHANGELOG / README / Release 说明数字一致、无未验证项冒充实测
- [ ] 用户运行中的 exe 进程未受影响（PID 仍存活、文件哈希未变）
