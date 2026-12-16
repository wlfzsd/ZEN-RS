# theme=perf status=active date=2026-12-09
<#
.SYNOPSIS
  规则装载内存分阶段采样：起一个 --headless 实例，等"后台刷新完成"后用 Get-Process
  读 WorkingSet64 / PrivateMemorySize64 两次（间隔 5 秒取稳定值），按 PID 精准停止。

.DESCRIPTION
  为什么不用 perf_probe.ps1：那个脚本面向"空转/负载"的 CPU+内存趋势；本脚本专门量
  **全量规则装载完成后的稳态内存**，并额外记录"监听刚就绪"与"后台刷新完成"两个节点，
  便于区分「缓存引擎」与「热替换后引擎」的占用（背景刷新会重建整个引擎）。

  用法：
    pwsh -NoProfile -File scripts\mem_stage_probe.ps1 -Port 17961
    pwsh -NoProfile -File scripts\mem_stage_probe.ps1 -Port 17962 -WaitRefreshSec 180 -Samples 3

  输出（末行固定）：
    MEM_RESULT pid=<pid> port=<port> ws_ready_mb=<> private_ready_mb=<> ws_refresh_mb=<>
    private_refresh_mb=<> ws_stable1_mb=<> private_stable1_mb=<> ws_stable2_mb=<>
    private_stable2_mb=<> threads=<> handles=<> elapsed_load_s=<>
  日志同时写入 测试临时\mem\<stamp>.log。
#>
[CmdletBinding()]
param(
    [int]$Port = 17961,
    [string]$Exe = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe'),
    [int]$WaitRefreshSec = 180,
    [int]$Samples = 2,
    [int]$SampleIntervalSec = 5
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $root '测试临时\mem'
New-Item -ItemType Directory -Force $outDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$logPath = Join-Path $outDir ("mem-$stamp.log")
$zenLog = Join-Path $env:LOCALAPPDATA 'Zen\Logs\zen-plus-rs.log'

function Write-Log([string]$line) {
    $ts = Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fffK'
    Write-Output ("{0} {1}" -f $ts, $line)
}

if (-not (Test-Path -LiteralPath $Exe)) {
    Write-Log "MEM_FAIL=缺少可执行文件 $Exe"
    exit 2
}
$busy = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($busy) {
    Write-Log "MEM_FAIL=端口 $Port 已被占用（PID $($busy[0].OwningProcess)）"
    exit 3
}

# 记录日志偏移，只搜本次新增行（避免旧日志里的"后台刷新完成"误判）。
$logOffset = 0
if (Test-Path -LiteralPath $zenLog) {
    $logOffset = (Get-Content -LiteralPath $zenLog -ErrorAction SilentlyContinue | Measure-Object).Count
}

$stdout = Join-Path $outDir ("stdout-$stamp.log")
$stderr = Join-Path $outDir ("stderr-$stamp.log")
$started = Get-Date
$proc = Start-Process -FilePath $Exe -ArgumentList @('--headless', '--port', "$Port") -PassThru `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr
$procId = $proc.Id
$startTime = (Get-Process -Id $procId).StartTime
Write-Log "MEM_START pid=$procId port=$Port exe=$Exe started=$($startTime.ToString('o'))"

function Get-Sample([string]$tag) {
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if (-not $p) { Write-Log "MEM_FAIL=进程已退出 tag=$tag"; return $null }
    [pscustomobject]@{
        tag        = $tag
        ws_mb      = [math]::Round($p.WorkingSet64 / 1MB, 1)
        private_mb = [math]::Round($p.PrivateMemorySize64 / 1MB, 1)
        threads    = $p.Threads.Count
        handles    = $p.HandleCount
    }
}

# 1) 等端口监听（缓存引擎装载完成）
$ready = $false
for ($i = 0; $i -lt 300; $i++) {
    Start-Sleep -Milliseconds 200
    if (-not (Get-Process -Id $procId -ErrorAction SilentlyContinue)) { break }
    if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) { $ready = $true; break }
}
if (-not $ready) {
    $alive = [bool](Get-Process -Id $procId -ErrorAction SilentlyContinue)
    Write-Log "MEM_FAIL=端口未就绪（进程存活=$alive）"
    if ($alive) { Stop-Process -Id $procId -Force }
    exit 4
}
$readyElapsed = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
Start-Sleep -Seconds 2
$sReady = Get-Sample 'ready'
Write-Log ("MEM_READY elapsed_s={0} ws_mb={1} private_mb={2}" -f $readyElapsed, $sReady.ws_mb, $sReady.private_mb)

# 2) 等后台刷新完成（热替换整引擎）——以本次新增日志行为准
$refreshSeen = $false
$deadline = (Get-Date).AddSeconds($WaitRefreshSec)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
    if (-not (Get-Process -Id $procId -ErrorAction SilentlyContinue)) { break }
    if (Test-Path -LiteralPath $zenLog) {
        $newLines = Get-Content -LiteralPath $zenLog -ErrorAction SilentlyContinue |
            Select-Object -Skip $logOffset
        if ($newLines | Where-Object { $_ -match '后台刷新完成|后台刷新过滤列表失败' }) {
            $refreshSeen = $true
            break
        }
    }
}
$refreshElapsed = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
$sRefresh = Get-Sample 'refresh'
if ($refreshSeen) {
    Write-Log ("MEM_REFRESH elapsed_s={0} ws_mb={1} private_mb={2}" -f $refreshElapsed, $sRefresh.ws_mb, $sRefresh.private_mb)
} else {
    Write-Log ("MEM_REFRESH=NOT_SEEN elapsed_s={0}（继续按稳定值采样）" -f $refreshElapsed)
}

# 3) 稳定值：间隔采样 N 次（默认 2 次，取第二次为稳态）
$last = $sRefresh
for ($i = 1; $i -le $Samples; $i++) {
    Start-Sleep -Seconds $SampleIntervalSec
    $last = Get-Sample "stable$i"
    Write-Log ("MEM_STABLE i={0} ws_mb={1} private_mb={2} threads={3} handles={4}" -f $i, $last.ws_mb, $last.private_mb, $last.threads, $last.handles)
}

$alive = Get-Process -Id $procId -ErrorAction SilentlyContinue
if ($alive -and $alive.StartTime -eq $startTime) {
    Stop-Process -Id $procId -Force
    Start-Sleep -Milliseconds 500
} else {
    Write-Log "MEM_WARN=PID/启动时间不匹配，跳过停止（pid=$procId）"
}
$portStill = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
Write-Log ("MEM_STOP pid={0} port_released={1}" -f $procId, (-not [bool]$portStill))

$result = "MEM_RESULT pid={0} port={1} ws_ready_mb={2} private_ready_mb={3} ws_refresh_mb={4} private_refresh_mb={5} ws_stable1_mb={6} private_stable1_mb={7} ws_stable2_mb={8} private_stable2_mb={9} threads={10} handles={11} elapsed_load_s={12}" -f `
    $procId, $Port, $sReady.ws_mb, $sReady.private_mb, $sRefresh.ws_mb, $sRefresh.private_mb,
    $last.ws_mb, $last.private_mb, $last.ws_mb, $last.private_mb, $last.threads, $last.handles, $readyElapsed
Write-Log $result
exit 0
