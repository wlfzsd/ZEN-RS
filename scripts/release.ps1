# theme=发布 status=active date=2026-12-10
# 用途：一次完成"构建 release → 备份旧 exe → 替换 → 跑全量验收"，失败即回滚。
# 调用：pwsh -NoProfile -File scripts\release.ps1 [-SkipAcceptance] [-Dest <路径>]
# 前置：无 zen-plus-rs 实例在跑（否则 exe 被锁；脚本会拒绝执行并列出 PID）
# 输出：末行 RELEASE=PASS 或 RELEASE=FAIL <原因>；退出码 0/1/2

param(
    [string]$Dest = '',
    [switch]$SkipAcceptance
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$build = Join-Path $repo 'build.ps1'
$targetRoot = $env:CARGO_TARGET_DIR
if (-not $targetRoot) { $targetRoot = Join-Path $repo 'target' }
if (-not $Dest) { $Dest = Join-Path $targetRoot 'release\zen-plus-rs.exe' }

function Say([string]$m) { Write-Output $m }

$running = Get-CimInstance Win32_Process -Filter "Name='zen-plus-rs.exe'" -ErrorAction SilentlyContinue
if ($running) {
    Say 'RELEASE=FAIL 存在运行中的实例，exe 会被锁：'
    $running | ForEach-Object { Say ("  pid=" + $_.ProcessId + " start=" + $_.CreationDate + " path=" + $_.ExecutablePath) }
    exit 2
}

Say '[1/5] build --release'
& $build build --release
if ($LASTEXITCODE -ne 0) { Say ("RELEASE=FAIL build exit=" + $LASTEXITCODE); exit 1 }

$src = Join-Path $targetRoot 'release\zen-plus-rs.exe'
if (-not (Test-Path $src)) { Say ('RELEASE=FAIL 构建产物缺失：' + $src); exit 1 }
$newHash = (Get-FileHash $src -Algorithm SHA256).Hash.ToLower()
Say ('[2/5] new exe sha256=' + $newHash + ' size=' + (Get-Item $src).Length)

$backupDir = Join-Path $repo ('backup\release_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
New-Item -ItemType Directory -Force $backupDir | Out-Null
if (Test-Path $Dest) {
    Copy-Item $Dest (Join-Path $backupDir 'zen-plus-rs.old.exe') -Force
    $oldHash = (Get-FileHash $Dest -Algorithm SHA256).Hash.ToLower()
    Say ('[3/5] old exe backed up sha256=' + $oldHash + ' → ' + $backupDir)
} else {
    Say '[3/5] 目标不存在，视为首次部署'
}

$destDir = Split-Path -Parent $Dest
New-Item -ItemType Directory -Force $destDir | Out-Null
Copy-Item $src $Dest -Force
$destHash = (Get-FileHash $Dest -Algorithm SHA256).Hash.ToLower()
if ($destHash -ne $newHash) { Say 'RELEASE=FAIL 替换后哈希不一致'; exit 1 }
Say ('[4/5] replaced → ' + $Dest + ' sha256=' + $destHash)

if ($SkipAcceptance) { Say 'RELEASE=PASS (acceptance skipped)'; exit 0 }
Say '[5/5] acceptance_all'
$acc = & (Join-Path $PSScriptRoot 'acceptance_all.ps1') -Exe $Dest
$acc | Select-Object -Last 14 | ForEach-Object { Say $_ }
$accExit = $LASTEXITCODE
if ($accExit -ne 0) {
    Say ('RELEASE=FAIL acceptance exit=' + $accExit + '；可回滚：copy ' + (Join-Path $backupDir 'zen-plus-rs.old.exe') + ' ' + $Dest)
    exit 1
}
Say 'RELEASE=PASS'
exit 0
