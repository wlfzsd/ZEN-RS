# theme=quit-hidden status=oneoff date=2026-12-10
# `--quit` 修复的 preflight 驱动：按 case 跑 crates/zen-gui 的真实测试，打印机读汇总行。
# 用法：pwsh -NoProfile -File crates\zen-gui\tests\quit_hidden_preflight.ps1 -Case no_instance|event_name|two_dirs
# 输出：末行 `PREFLIGHT <case>: PASS` 且 exit=0；失败打印 `PREFLIGHT <case>: FAIL ...` 且 exit=1。
param(
    [Parameter(Mandatory = $true)][ValidateSet('no_instance', 'event_name', 'two_dirs')][string]$Case
)
$ErrorActionPreference = 'Stop'
$scriptRoot = Split-Path -Parent $PSScriptRoot      # crates/zen-gui
$crateRoot = Split-Path -Parent $scriptRoot         # crates
$projectRoot = Split-Path -Parent $crateRoot        # zen-plus-rs
# 默认使用仓库内 target；需要独立目录时在调用前设 $env:CARGO_TARGET_DIR（不裸用 cargo）。
if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $projectRoot 'target' }
$buildScript = Join-Path $projectRoot 'build.ps1'
$logPath = Join-Path $PSScriptRoot ("preflight_{0}.log" -f $Case)
$cargoArgs = switch ($Case) {
    'no_instance' { @('test', '-p', 'zen-gui', '--test', 'quit_hidden', 't3_', '--', '--nocapture') }
    'event_name' { @('test', '-p', 'zen-gui', '--bin', 'zen-plus-rs', 'quit_event_name', '--', '--nocapture') }
    'two_dirs' { @('test', '-p', 'zen-gui', '--test', 'quit_hidden', 't4_', '--', '--nocapture') }
}
& pwsh -NoProfile -File $buildScript @cargoArgs *> $logPath
$cargoExit = $LASTEXITCODE
$tailLines = Get-Content -Path $logPath -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 20
$tailLines | Write-Output
if ($cargoExit -ne 0) {
    Write-Output ("PREFLIGHT {0}: FAIL (cargo exit={1})" -f $Case, $cargoExit)
    exit 1
}
$text = Get-Content -Path $logPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
if ($text -notmatch 'test result: ok') {
    Write-Output ("PREFLIGHT {0}: FAIL (no 'test result: ok')" -f $Case)
    exit 1
}
Write-Output ("PREFLIGHT {0}: PASS" -f $Case)
exit 0
