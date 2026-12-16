# theme=zen-plus-rs status=active date=2026-12-09
<#
.SYNOPSIS
  S3 预检脚本：按应用分流（proxy.routing.apps）与 PAC 按进程的三种高风险面各跑一组真实 cargo 测试，
  通过后打印机器可读状态串（stage_gate S3 的 preflight 会真跑本脚本并核对状态串）。

.DESCRIPTION
  fail     = 拿不到对端 PID（Unavailable）时必须默认放行到上游 proxy，不能 panic/静默。
  edge     = mode/规则表边界：空/未知 mode、大小写、去 .exe 主名、目录前缀、未匹配。
  consumer = 端到端三条路径：block 403 / direct 不经 filter 与 upstream / proxy 走 filter。

  每个用例都跑真实 cargo 测试（经 build.ps1 注入 MSVC 环境），测试失败时退出码 1、不打印状态串。

用法：pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\verify_approute.ps1 -Case fail|edge|consumer
退出码：0=状态串已打印；1=对应测试失败；2=参数错误
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('fail', 'edge', 'consumer')]
    [string]$Case
)

$ErrorActionPreference = 'Stop'
$projRoot = Split-Path -Parent $PSScriptRoot
$buildPs1 = Join-Path $projRoot 'build.ps1'

function Invoke-Build([string[]]$CargoArgs) {
    $all = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $buildPs1) + $CargoArgs
    & pwsh $all
    if ($LASTEXITCODE -ne 0) { exit 1 }
}

switch ($Case) {
    'fail' {
        Invoke-Build @('test', '-p', 'zen-net', '--test', 'approute_test', 'unavailable_lookup_falls_back_to_proxy')
        Write-Output 'state=unavailable-falls-back-to-proxy'
    }
    'edge' {
        Invoke-Build @('test', '-p', 'zen-net', '--lib', 'approute::tests')
        Write-Output 'edge=mode-and-rule-edge-cases-ok'
    }
    'consumer' {
        Invoke-Build @('test', '-p', 'zen-net', '--test', 'approute_test', 'end_to_end')
        Write-Output 'consumer=block-direct-proxy-paths-ok'
    }
}
exit 0