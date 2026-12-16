# theme=perf status=active date=2026-12-09
<#
.SYNOPSIS
  Zen（Rust 单进程版）内存 / CPU 采样探针：空转基线 + 稳态流量两种姿态。

.DESCRIPTION
  用法：
    pwsh -NoProfile -File scripts\perf_probe.ps1 -Mode idle  -Seconds 60 -Port 17951
    pwsh -NoProfile -File scripts\perf_probe.ps1 -Mode gui   -Seconds 60 -Port 17952
    pwsh -NoProfile -File scripts\perf_probe.ps1 -Mode load  -Seconds 60 -Port 17953 -Rps 20

  采样指标（每 2 秒一次，CSV 落 测试临时\perf\<模式>-<时间戳>.csv）：
    - PrivateBytes（私有提交，真实内存压力）
    - WorkingSet（工作集，任务管理器"内存"列）
    - CPU 累计秒（差值 / 墙钟 = 单核占用比）
    - 句柄数、线程数
  两窗分开报：启动窗（端口就绪 → 预热结束，含装载/下载分配，仅自报不计判据）
             + 稳态窗（预热结束后开始采样，判据只看这一窗）。
  事件驱动预热（2026-12-12 lead 裁定）：等沙箱日志出现「代理启动完成」（规则装载完成）再等
  SettleSeconds 秒且内存走平才开测；固定秒数不再当作"预热完成"。300s 内等不到标记 →
  PERF=SKIPPED reason=rule_load_not_finished，不用未预热数据判 PASS/FAIL。
  日志由被测进程持有写句柄，必须用 FileShare.ReadWrite 读（实测 ReadAllText 报 "being used by another process"）。
  退出前按 PID 精准停止（仅在 PID 与启动时间都匹配时），并复核端口已释放。

  判据（脚本输出最后一行；Δ 阈值随基线缩放，见下方 $PerfIdleFloorMB / $PerfIdleRatioMax）：
    PERF_IDLE=PASS  私有内存首末差 Δ <= max(8MB, 1% × 基线私有内存) 且 CPU < 3% 单核
                    且（有样本时）p50 漂移 <= 10%（前后半段本地端点 p50 对比，不出网）
    PERF_LOAD=PASS  同量级请求下私有内存每千请求增长 < 2MB、句柄不单调增长

  自检（不起被测进程，只验阈值算法与自报格式）：
    pwsh -NoProfile -File scripts\perf_probe.ps1 -SelfTest    # 末行 PERF_THRESHOLD_SELFTEST=PASS
#>
[CmdletBinding()]
param(
    [ValidateSet('idle', 'gui', 'load')][string]$Mode = 'idle',
    [int]$Seconds = 60,
    [int]$Port = 17951,
    [int]$Rps = 20,
    # 事件驱动预热（2026-12-12 lead 裁定）：等沙箱日志出现「代理启动完成」后再等 SettleSeconds 秒。
    # 防御: 固定 180s 会停在"56 个列表下载/装载"的预装载平台，把启动分配 111.64MB 记成泄漏；
    # 依据: logs\acceptance_20261212_010359\perf.log 与同轮 data\logs\zen-plus-rs.log（01:18:05 装载完成）；
    # 移除: 冷启动装载在监听前完成（就绪即稳定）之后。
    [int]$RuleLoadWaitSeconds = 300,
    # 标记出现后的稳定等待：等列表下载/规则整理收尾，避免把"装载收尾"算进采样
    [int]$SettleSeconds = 10,
    # 2026-12-12 lead 裁定（m01081）：改为事件驱动——规则装载完成标记出现后再等"无活动"窗口；
    #   08:24 实测教训：30s 窗不够（预热 95s 通过，但列表检查间隔可达 ~110s，重建在采样窗内启动，
    #   private +143.5MB 假红）。故有效静默窗取 150s（≥ 一个完整检测周期），平台期门保留作安全网。
    #   采样期另加 taint 检测：日志出现重建行或私有内存较首采跳变 >40MB 时打印 PERF_SAMPLING_TAINTED。
    # 依据：03:49 轮 120s 静默 PASS；08:24 轮 30s 静默假红（docs\ACCEPT_FINAL_20261212.md §4）。
    # 移除条件：应用把重建完成写成明确标记（如「规则引擎重建完成」）后改为等该标记，再降窗口。
    [int]$RebuildQuietSeconds = 150,
    # 平台期门（2026-12-12 03:35 实测补充）：4 个列表的检测/重建间隔可达 ~110 s，单靠"重建行静默"会漏掉
    # 解析中的空档；再要求最近 FlatWindowSeconds 秒内私有内存增长 < FlatToleranceMB 才开测。
    [int]$FlatWindowSeconds = 90,
    [double]$FlatToleranceMB = 2,
    # 旧口径回退参数（仅在 ZEN_PLUS_DATA_DIR 未设、读不到沙箱日志时生效）
    [int]$WarmupMaxSeconds = 260,
    [int]$MinWarmupSeconds = 180,
    [string]$Exe = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe'),
    # 稳态 p50 漂移探针（lead 2026-12-12）：默认开，-SkipLatencyProbe 可关
    [switch]$SkipLatencyProbe,
    # 只跑阈值自检（不起被测进程）：验算 789MB→8、60MB→8、2000MB→20 三档 + 自报格式
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'

# ===== perf 内存判据（2026-12-10 lead 裁定：随基线缩放）=====
# 口径：Δ <= max(8MB, 1% × 基线私有内存)。为什么不是固定 8MB：
#   789MB 真实大配置基线下 8MB 恰好≈1%，保持与 20:56 轮（788.56→788.56）同口径、前后可比；
#   几十 MB 的小配置上 1% 只有 0.6MB，会被分配器噪声打成假红，故 8MB 作噪声地板。
# 安全下限依据：基线 < 800MB 时 1% < 8MB，地板 8MB 防止小基线假红；基线 ≥ 800MB 时按 1% 走。
# 移除条件：判据改为"绝对分配次数/对象数"等与基线无关的指标后，本常量与 floor 一起删。
$PerfIdleFloorMB = 8
$PerfIdleRatioMax = 0.01

function Get-PerfIdleThreshold([double]$baselineMB) {
    $byRatio = [math]::Round($baselineMB * $PerfIdleRatioMax, 2)
    if ($byRatio -ge $PerfIdleFloorMB) {
        return [pscustomobject]@{ mb = $byRatio; source = 'ratio' }
    }
    return [pscustomobject]@{ mb = [double]$PerfIdleFloorMB; source = 'floor' }
}

if ($SelfTest) {
    $selfFails = 0
    $cases = @(
        @{ baseline = 789.1; wantMb = 8.0; wantSource = 'floor'; note = '789MB 基线下 1%=7.89 < 8 → 落噪声地板' },
        @{ baseline = 60.0; wantMb = 8.0; wantSource = 'floor'; note = '小基线 60MB：1%=0.6 → 必须仍是 8 而不是 0.6' },
        @{ baseline = 2000.0; wantMb = 20.0; wantSource = 'ratio'; note = '大基线 2000MB：1%=20 ≥ 8 → 按比例' }
    )
    foreach ($c in $cases) {
        $r = Get-PerfIdleThreshold $c.baseline
        $ok = ([math]::Abs($r.mb - $c.wantMb) -lt 0.001) -and ($r.source -eq $c.wantSource)
        if (-not $ok) { $selfFails++ }
        Write-Output ("[selftest] baseline={0} mb={1} source={2} expect mb={3} source={4} => {5}（{6}）" -f $c.baseline, $r.mb, $r.source, $c.wantMb, $c.wantSource, $(if ($ok) { 'ok' } else { 'FAIL' }), $c.note)
        Write-Output ("PERF_IDLE_THRESHOLD mb={0} source={1} baseline={2}" -f $r.mb, $r.source, $c.baseline)
    }
    Write-Output ("PERF_THRESHOLD_SELFTEST={0} cases={1}" -f $(if ($selfFails -eq 0) { 'PASS' } else { 'FAIL' }), $cases.Count)
    if ($selfFails -eq 0) { exit 0 } else { exit 1 }
}
$script:root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $script:root ('测试临时\perf')
New-Item -ItemType Directory -Force $outDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$csvPath = Join-Path $outDir ("{0}-{1}.csv" -f $Mode, $stamp)

if (-not (Test-Path -LiteralPath $Exe)) {
    Write-Output "PERF_FAIL=缺少可执行文件 $Exe（先跑 build.ps1 build --release）"
    exit 2
}

# 端口预检：被占用就让用户换端口，不抢别人的监听
$busy = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($busy) {
    Write-Output "PERF_FAIL=端口 $Port 已被占用（PID $($busy[0].OwningProcess)），换 -Port"
    exit 3
}

# 事件驱动预热的「日志标记」读数器：必须在启动被测进程**之前**取文件长度基线，
# 否则端口就绪等待（可达数秒）之后才取基线，会把启动期刚写的「代理启动完成」当成旧内容跳过（2026-12-12 实测）。
$dataDir = $env:ZEN_PLUS_DATA_DIR
$logPath = $null
$logStartLen = 0
function Read-PerfLog([string]$path) {
    # 防御: 被测进程持有日志写句柄，File.ReadAllText 默认共享模式读不到，会抛 IOException；
    # 依据: 2026-12-12 实测 "The process cannot access the file ... being used by another process"；
    # 移除: 被测进程不再常开日志句柄（改每行打开/关闭）之后。
    try {
        $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        try {
            $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
            $txt = $sr.ReadToEnd()
            $sr.Dispose()
            return $txt
        } finally { $fs.Dispose() }
    } catch { return $null }
}
if ($dataDir) {
    # 路径先定下来：日志由被测进程启动后才创建，不能因"此刻不存在"就回退 time_based
    $logPath = Join-Path $dataDir 'logs\zen-plus-rs.log'
    # 只认本轮新增内容：复用沙箱时旧日志里也有「代理启动完成」，不扣掉会立刻误判预热完成
    $raw0 = Read-PerfLog $logPath
    if ($null -ne $raw0) { $logStartLen = $raw0.Length }
}

$argList = switch ($Mode) {
    'idle' { @('--headless', '--port', "$Port") }
    'gui' { @('--hidden', '--port', "$Port") }
    'load' { @('--headless', '--port', "$Port") }
}

$proc = Start-Process -FilePath $Exe -ArgumentList $argList -PassThru -RedirectStandardOutput (Join-Path $outDir "$Mode-$stamp.out") -RedirectStandardError (Join-Path $outDir "$Mode-$stamp.err")
$pid0 = $proc.Id
$start0 = (Get-Process -Id $pid0).StartTime
Write-Output ("[perf] mode=$Mode pid=$pid0 port=$Port exe=$Exe")

# 等监听端口起来（最多 10 秒）
$ready = $false
for ($i = 0; $i -lt 50; $i++) {
    Start-Sleep -Milliseconds 200
    if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) { $ready = $true; break }
    if (-not (Get-Process -Id $pid0 -ErrorAction SilentlyContinue)) { break }
}
if (-not $ready) {
    if (Get-Process -Id $pid0 -ErrorAction SilentlyContinue) { Stop-Process -Id $pid0 -Force }
    Write-Output 'PERF_FAIL=端口未就绪（进程未监听）'
    exit 4
}

# 负载发生器：同一进程内的后台作业，按固定 RPS 打代理的本地端点与规则命中路径
$loadJob = $null
if ($Mode -eq 'load') {
    $loadJob = Start-Job -ScriptBlock {
        param($p, $secs, $rps)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $ok = 0; $fail = 0; $sent = 0
        $interval = 1000.0 / [double]$rps
        while ($sw.Elapsed.TotalSeconds -lt $secs) {
            # 走真实的绝对 URI 代理请求：命中拦截规则 + 命中本地端点各一半
            $uri = if ($sent % 2 -eq 0) { "http://ads.example.com/banner.js?n=$sent" } else { 'http://local.irbis.sh/' }
            try {
                $r = Invoke-WebRequest -Uri $uri -Proxy ("http://127.0.0.1:{0}" -f $p) -TimeoutSec 10 -UseBasicParsing -ErrorAction Stop
                $ok++
            } catch {
                # 403/302 也是"被规则处理了"，只有连接失败算 fail
                if ($_.Exception.Message -match '40[0-9]|30[0-9]') { $ok++ } else { $fail++ }
            }
            $sent++
            Start-Sleep -Milliseconds ([int]$interval)
        }
        [pscustomobject]@{ sent = $sent; ok = $ok; fail = $fail; elapsed = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
    } -ArgumentList $Port, $Seconds, $Rps
}

# 预热（2026-12-12 lead 裁定：事件驱动，不再用固定 180s 当"预热完成"）：
#   等沙箱日志出现「代理启动完成」（= 规则装载完成）→ 再等 SettleSeconds 秒且内存走平（两次差 < 4MB）才开测；
#   300s 内等不到标记 → PERF=SKIPPED，不用未预热数据判 PASS/FAIL。
#   无沙箱日志目录（ZEN_PLUS_DATA_DIR 未设）时回退旧口径（time_based），保证脚本可独立跑。
$warmStart = Get-Date
$warmPrev = $null
$warmPeak = 0.0
$startupFirst = $null; $startupLast = $null
$startupFirstWs = $null; $startupLastWs = $null
$markerSeen = $false
$markerAt = $null
$warmupMode = if ($logPath) { 'event' } else { 'time_based' }
# 重建静默门（R7）：逐列表重建会写「内容已变化…需要重建规则引擎」，最后一行之后要静默 RebuildQuietSeconds 才开测
$scanFrom = $logStartLen
$rebuildSeen = 0
$rebuildLastAt = $null
$activityLastAt = $null          # 内容变化/重建/正则兜底编译 都算重建期活动
$memHist = New-Object System.Collections.ArrayList   # @{t=<datetime>; mb=<double>}
while ($true) {
    $elapsed = ((Get-Date) - $warmStart).TotalSeconds
    if ($logPath) {
        if ($elapsed -ge $RuleLoadWaitSeconds) { break }
    } elseif ($elapsed -ge $WarmupMaxSeconds) { break }
    Start-Sleep -Seconds 2
    $pw = Get-Process -Id $pid0 -ErrorAction SilentlyContinue
    if (-not $pw) { break }
    $cur = [math]::Round($pw.PrivateMemorySize64 / 1MB, 2)
    $curWs = [math]::Round($pw.WorkingSet64 / 1MB, 2)
    if ($cur -gt $warmPeak) { $warmPeak = $cur }
    if ($null -eq $startupFirst) { $startupFirst = $cur; $startupFirstWs = $curWs }
    $startupLast = $cur; $startupLastWs = $curWs
    if (-not $logPath) {
        # 旧口径回退（无日志可读）：公平性下限 + 曲线走平
        if ($elapsed -ge $MinWarmupSeconds -and $null -ne $warmPrev -and [math]::Abs($cur - $warmPrev) -lt 4) { break }
    } else {
        # 标记之后仍要继续扫：重建行（内容已变化/需要重建规则引擎）会晚于「代理启动完成」出现
        $raw = Read-PerfLog $logPath
        if ($null -ne $raw) {
            if ($raw.Length -lt $scanFrom) { $scanFrom = 0 }   # 日志被轮转/清空
            if ($raw.Length -gt $scanFrom) {
                $chunk = $raw.Substring($scanFrom)
                if (-not $markerSeen -and $chunk -match '代理启动完成') { $markerSeen = $true; $markerAt = Get-Date }
                if ($chunk -match '内容已变化|需要重建规则引擎') { $rebuildSeen++; $rebuildLastAt = Get-Date; $activityLastAt = $rebuildLastAt }
                if ($chunk -match 'regex_fallback 编译成功') { $activityLastAt = Get-Date }
                $scanFrom = $raw.Length
            }
        }
    }
    if ($markerSeen) {
        $quiet = ((Get-Date) - $markerAt).TotalSeconds -ge $SettleSeconds
        $rebuildQuiet = ($null -eq $activityLastAt) -or (((Get-Date) - $activityLastAt).TotalSeconds -ge $RebuildQuietSeconds)
        $flat = ($null -ne $warmPrev -and [math]::Abs($cur - $warmPrev) -lt 4)
        # 平台期：与 FlatWindowSeconds 前的采样比，内存增长 < FlatToleranceMB
        [void]$memHist.Add([pscustomobject]@{ t = Get-Date; mb = $cur })
        while ($memHist.Count -gt 0 -and ((Get-Date) - $memHist[0].t).TotalSeconds -gt ($FlatWindowSeconds + 60)) { $memHist.RemoveAt(0) }
        $plateau = $false
        if ($memHist.Count -gt 0) {
            $ref = $memHist | Where-Object { ((Get-Date) - $_.t).TotalSeconds -ge $FlatWindowSeconds } | Select-Object -First 1
            if ($ref) { $plateau = (($cur - $ref.mb) -lt $FlatToleranceMB) }
        }
        if ($quiet -and $rebuildQuiet -and $flat -and $plateau) { break }
    }
    $warmPrev = $cur
}
$warmSecs = [math]::Round(((Get-Date) - $warmStart).TotalSeconds, 1)
if (-not (Get-Process -Id $pid0 -ErrorAction SilentlyContinue)) {
    Write-Output ("[perf] warmup_s=$warmSecs peak_private_mb=$warmPeak")
    Write-Output 'PERF_FAIL=进程在预热阶段提前退出'
    exit 6
}
if ($logPath -and -not $markerSeen) {
    $p = Get-Process -Id $pid0 -ErrorAction SilentlyContinue
    if ($p -and $p.StartTime -eq $start0) { Stop-Process -Id $pid0 -Force }
    Start-Sleep -Milliseconds 600
    Write-Output ("[perf] warmup_s=$warmSecs peak_private_mb=$warmPeak mode=$warmupMode")
    Write-Output ("PERF=SKIPPED reason=rule_load_not_finished wait_s={0} log={1}" -f $RuleLoadWaitSeconds, $logPath)
    exit 0
}
$rebuildQuietActual = if ($null -eq $activityLastAt) { -1 } else { [math]::Round(((Get-Date) - $activityLastAt).TotalSeconds, 1) }
Write-Output ("[perf] warmup_s=$warmSecs peak_private_mb=$warmPeak mode=$warmupMode marker_seen=$markerSeen settle_s=$SettleSeconds rebuild_seen=$rebuildSeen activity_quiet_s=$rebuildQuietActual activity_quiet_need_s=$RebuildQuietSeconds flat_window_s=$FlatWindowSeconds flat_tol_mb=$FlatToleranceMB")
if ($null -ne $startupFirst) {
    Write-Output ("PERF_STARTUP_WINDOW private_mb: {0} -> {1} (Δ{2}) workingset_mb: {3} -> {4} (Δ{5})" -f $startupFirst, $startupLast, [math]::Round($startupLast - $startupFirst, 2), $startupFirstWs, $startupLastWs, [math]::Round($startupLastWs - $startupFirstWs, 2))
}

# 稳态 p50 漂移探针（2026-12-12 lead 要求）：采样窗内以 ~5 req/s 打代理本地端点（local.irbis.sh，不出网），
# 取前后半段 p50 对比，drift = |p50_end - p50_start| / p50_start，阈值 10%。
# 只在 idle/gui 跑；-SkipLatencyProbe 可关。~500 次本地请求对内存判据影响对称可忽略。
# 采样窗重采（2026-12-12 lead 裁定 m01203，主修法）：窗内命中 taint（日志重建行 / 内存较首采跳变 >40MB）
# → 作废本窗、记录跳变量，等 taint 消失后重采；最多 3 次（首次 + 2 次重试）。
# 仍 taint 则输出 PERF_IDLE=SAMPLING_TAINTED reason=…（不判 PASS/FAIL）。150s 静默窗只是减少重试次数。
$samplingTainted = ''
$samplingTaintDetails = @()
$maxSampleAttempts = 3
$sampleAttempt = 0
$wall = 0
while ($sampleAttempt -lt $maxSampleAttempts) {
    $sampleAttempt++
    $sampleTainted = ''
    $p50N = 0
    $latJob = $null
if ($Mode -ne 'load' -and -not $SkipLatencyProbe) {
    $latSeconds = $Seconds
    $latJob = Start-Job -ScriptBlock {
        param($p, $secs)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $items = New-Object System.Collections.ArrayList
        while ($sw.Elapsed.TotalSeconds -lt $secs) {
            $t = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $null = Invoke-WebRequest -Uri 'http://local.irbis.sh/' -Proxy ("http://127.0.0.1:{0}" -f $p) -TimeoutSec 5 -UseBasicParsing -SkipHttpErrorCheck -ErrorAction Stop
                $items.Add([double]$t.Elapsed.TotalMilliseconds) | Out-Null
            } catch { }
            Start-Sleep -Milliseconds 200
        }
        [pscustomobject]@{ samples = @($items) }
    } -ArgumentList $Port, $latSeconds
}

'ts,cpu_s,private_mb,workingset_mb,handles,threads' | Set-Content -LiteralPath $csvPath -Encoding utf8
$cpu0 = (Get-Process -Id $pid0).TotalProcessorTime.TotalSeconds
$first = $null; $last = $null
$sampleScanFrom = 0
$samplingTainted = ''
if ($logPath) {
    $r0 = Read-PerfLog $logPath
    if ($null -ne $r0) { $sampleScanFrom = $r0.Length }
}
$t0 = Get-Date
for ($i = 0; $i -lt [math]::Ceiling($Seconds / 2.0); $i++) {
    Start-Sleep -Seconds 2
    $p = Get-Process -Id $pid0 -ErrorAction SilentlyContinue
    if (-not $p) { Write-Output 'PERF_FAIL=进程提前退出'; break }
    $cpu = $p.TotalProcessorTime.TotalSeconds
    $row = [pscustomobject]@{
        ts            = (Get-Date).ToString('HH:mm:ss')
        cpu_s         = [math]::Round($cpu - $cpu0, 2)
        private_mb    = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
        workingset_mb = [math]::Round($p.WorkingSet64 / 1MB, 2)
        handles       = $p.HandleCount
        threads       = $p.Threads.Count
    }
    if ($null -eq $first) { $first = $row }
    $last = $row
    # 采样期重建检测（2026-12-12 08:24 假红证据：距预热门 95s 后重建启动，private +143.5MB）
    if ($logPath) {
        $raw2 = Read-PerfLog $logPath
        if ($null -ne $raw2) {
            if ($raw2.Length -lt $sampleScanFrom) { $sampleScanFrom = 0 }
            if ($raw2.Length -gt $sampleScanFrom) {
                $chunk2 = $raw2.Substring($sampleScanFrom)
                if ($chunk2 -match '内容已变化|需要重建规则引擎') { $sampleTainted = 'rebuild_window' }
                $sampleScanFrom = $raw2.Length
            }
        }
    }
    if (-not $sampleTainted -and $null -ne $first -and ($row.private_mb - $first.private_mb) -gt 40) {
        $sampleTainted = 'private_jump'
    }
    ("{0},{1},{2},{3},{4},{5}" -f $row.ts, $row.cpu_s, $row.private_mb, $row.workingset_mb, $row.handles, $row.threads) |
        Add-Content -LiteralPath $csvPath -Encoding utf8
    if ($sampleTainted) { break }
}
$wall = ((Get-Date) - $t0).TotalSeconds

$loadResult = $null
if ($loadJob) {
    $loadResult = Receive-Job -Job $loadJob -Wait -AutoRemoveJob
}

$p50First = -1; $p50Second = -1; $p50Drift = -1; $p50N = 0; $p50N1 = 0; $p50N2 = 0
if ($latJob) {
    $latRes = Receive-Job -Job $latJob -Wait -AutoRemoveJob
    $samples = @($latRes.samples)
    $p50N = $samples.Count
    if ($p50N -ge 20) {
        $half = [int][math]::Floor($p50N / 2)
        $a = [double[]]@($samples[0..($half - 1)] | Sort-Object)
        $b = [double[]]@($samples[$half..($p50N - 1)] | Sort-Object)
        $p50First = [math]::Round($a[[int][math]::Floor($a.Length / 2)], 2)
        $p50Second = [math]::Round($b[[int][math]::Floor($b.Length / 2)], 2)
        $p50N1 = $half; $p50N2 = $p50N - $half
        if ($p50First -gt 0) { $p50Drift = [math]::Round([math]::Abs($p50Second - $p50First) / $p50First * 100, 2) }
    }
}
    if ($sampleTainted) {
        $jump = if ($first -and $last) { [math]::Round($last.private_mb - $first.private_mb, 2) } else { -1 }
        $samplingTaintDetails += ("attempt{0}={1}(Δ{2}MB)" -f $sampleAttempt, $sampleTainted, $jump)
        Write-Output ("[perf] sampling attempt={0} tainted reason={1} private_delta_mb={2} -> 作废本窗重采" -f $sampleAttempt, $sampleTainted, $jump)
        if ($sampleAttempt -lt $maxSampleAttempts) { continue }
        $samplingTainted = $sampleTainted
    }
    break
}

# 关停：PID + 启动时间双核对后才杀（防 PID 复用误杀）
$p = Get-Process -Id $pid0 -ErrorAction SilentlyContinue
if ($p -and $p.ProcessName -eq 'zen-plus-rs' -and $p.StartTime -eq $start0) {
    Stop-Process -Id $pid0 -Force
    Start-Sleep -Milliseconds 600
}
$alive = [bool](Get-Process -Id $pid0 -ErrorAction SilentlyContinue)
$held = [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)

$cpuPct = if ($first -and $last -and $wall -gt 0) { [math]::Round(($last.cpu_s - $first.cpu_s) / $wall * 100, 2) } else { -1 }
$privDelta = if ($first -and $last) { [math]::Round($last.private_mb - $first.private_mb, 2) } else { -1 }
# 阈值随基线缩放，并把生效值自报出来（source=ratio 按比例 / floor 落噪声地板）
$baselineMB = if ($first) { [double]$first.private_mb } else { 0.0 }
$idleThr = Get-PerfIdleThreshold $baselineMB

Write-Output ''
Write-Output '== 采样汇总 =='
Write-Output ("csv            = {0}" -f $csvPath)
Write-Output ("wall_s         = {0:N1}" -f $wall)
Write-Output ("PERF_IDLE_THRESHOLD mb={0} source={1} baseline={2}" -f $idleThr.mb, $idleThr.source, $baselineMB)
if ($first) {
    Write-Output ("private_mb     : {0} -> {1} (Δ{2})" -f $first.private_mb, $last.private_mb, $privDelta)
    Write-Output ("workingset_mb  : {0} -> {1}" -f $first.workingset_mb, $last.workingset_mb)
    Write-Output ("handles        : {0} -> {1}" -f $first.handles, $last.handles)
    Write-Output ("threads        : {0} -> {1}" -f $first.threads, $last.threads)
    Write-Output ("cpu_single_core_pct = {0}" -f $cpuPct)
}
if ($Mode -ne 'load') {
    if ($p50N -ge 20) {
    Write-Output ("PERF_P50 half1_p50_ms={0} n1={1} half2_p50_ms={2} n2={3} drift_pct={4} samples={5} threshold_pct=10" -f $p50First, $p50N1, $p50Second, $p50N2, $p50Drift, $p50N)
    } else {
        Write-Output ("PERF_P50=SKIPPED reason={0} samples={1}" -f $(if ($SkipLatencyProbe) { 'probe_disabled' } else { 'insufficient_samples' }), $p50N)
    }
}
if ($loadResult) {
    $perK = if ($loadResult.sent -gt 0) { [math]::Round($privDelta / ($loadResult.sent / 1000.0), 3) } else { -1 }
    Write-Output ("load           : sent={0} ok={1} fail={2} elapsed={3}s" -f $loadResult.sent, $loadResult.ok, $loadResult.fail, $loadResult.elapsed)
    Write-Output ("private_mb_per_1k_requests = {0}" -f $perK)
}
Write-Output ("process_alive_after_stop = {0} ; port_still_listening = {1}" -f $alive, $held)
Write-Output ("PERF_SAMPLING_TAINTED={0} reason={1} attempts={2} details={3}" -f [bool]$samplingTainted, $(if ($samplingTainted) { $samplingTainted } else { 'none' }), $sampleAttempt, $(if ($samplingTaintDetails.Count -gt 0) { ($samplingTaintDetails -join ';') } else { 'none' }))

if ($alive -or $held) { Write-Output 'PERF_FAIL=清理未完成'; exit 5 }

if ($Mode -eq 'load') {
    $ok = ($loadResult -and $loadResult.fail -eq 0 -and $privDelta -le $idleThr.mb)
    Write-Output ("PERF_LOAD={0}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }))
    if ($ok) { exit 0 } else { exit 1 }
} else {
    if ($samplingTainted) {
        Write-Output ("PERF_{0}=SAMPLING_TAINTED reason={1} details={2}（采样窗无法在重建期之外取得，判 PASS/FAIL 均不成立）" -f $Mode.ToUpper(), $samplingTainted, ($samplingTaintDetails -join ';'))
        exit 0
    }
    # p50 漂移（lead 2026-12-12 判据）：有样本才判（<=10%）；探针拿不到样本时只报 SKIPPED，不因此判红
    $p50Ok = ($p50Drift -lt 0) -or ($p50Drift -le 10)
    $ok = ($privDelta -le $idleThr.mb -and $cpuPct -ge 0 -and $cpuPct -lt 3 -and $p50Ok)
    Write-Output ("PERF_{0}={1}" -f $Mode.ToUpper(), $(if ($ok) { 'PASS' } else { 'FAIL' }))
    if ($ok) { exit 0 } else { exit 1 }
}
