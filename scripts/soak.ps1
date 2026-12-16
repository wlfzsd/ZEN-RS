# theme=soak status=active date=2026-12-10
# 用途：zen-plus-rs 可复用的长稳（soak）脚本。启动被测 exe（沙箱 env，headless），
#       周期采样（私有内存/工作集/句柄/线程/CPU 累计+瞬时%/端口可连/进程存活），
#       每 60s 发一组真实请求（经代理访问 baidu / qq / bilibili，记录状态码与耗时），
#       收尾只按自记 PID 精准停止，产出 soak.csv、soak-requests.csv、soak-summary.md。
# 调用：
#   pwsh -NoProfile -File scripts\soak.ps1                               # 默认 30 分钟，release exe，端口 18080
#   pwsh -NoProfile -File scripts\soak.ps1 -Minutes 60                   # 60 分钟长稳
#   pwsh -NoProfile -File scripts\soak.ps1 -Exe <路径> -Port 18080 -IntervalSec 5 -OutDir <目录>
#   pwsh -NoProfile -File scripts\soak.ps1 -SandboxSrc <沙箱模板目录>    # 换 cfg/data 模板（默认见下）
# 输入：release exe（本脚本只读不写）；沙箱模板 cfg\config.json + data\（默认 测试临时\realweb-latch-new4-20261210-092242），
#       脚本把它复制到 OutDir\_sandbox 后启动（配置与数据目录都是新副本，绝不读写真实用户目录）。
# 输出：OutDir\soak.csv（采样）、OutDir\soak-requests.csv（请求）、OutDir\soak-summary.md（汇总）、pid.txt。
#       末行固定 SOAK=PASS|FAIL <原因>；退出码 0=PASS，1=FAIL，2=环境不满足。
# 判据（全部满足才 PASS）：进程全程存活 ∧ 请求成功率 ≥99% ∧ 私有内存斜率 <0.5 MB/min ∧ 句柄非单调增长。
# 进程纪律：只用 Start-Process -PassThru 自记 PID；收尾只 Stop-Process -Id（先核对 PID+启动时间）；
#           严禁 Stop-Process -Name / taskkill /IM / 任何按名称批量终止。
param(
    [int]$Minutes = 30,
    [string]$Exe = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe'),
    [int]$Port = 18080,
    [int]$IntervalSec = 5,
    [string]$OutDir = '',
    [string]$SandboxSrc = '',
    [int]$StartupTimeoutSec = 300,
    [string]$TrafficUrls = 'https://www.baidu.com/,https://www.qq.com/,https://www.bilibili.com/'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (-not $OutDir) { $OutDir = Join-Path $repo ('logs\soak-' + $stamp) }
if (-not $SandboxSrc) { $SandboxSrc = Join-Path $repo '测试临时\realweb-latch-new4-20261210-092242' }
$OutDir = [System.IO.Path]::GetFullPath($OutDir)
$SandboxSrc = [System.IO.Path]::GetFullPath($SandboxSrc)
Write-Output ('outdir=' + $OutDir)
Write-Output ('sandbox_src=' + $SandboxSrc)
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$soakCsv = Join-Path $OutDir 'soak.csv'
$reqCsv = Join-Path $OutDir 'soak-requests.csv'
$sumMd = Join-Path $OutDir 'soak-summary.md'
$outLog = Join-Path $OutDir 'stdout.log'
$errLog = Join-Path $OutDir 'stderr.log'
$pidFile = Join-Path $OutDir 'pid.txt'

$cores = [Environment]::ProcessorCount
$urls = @($TrafficUrls -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$failReasons = New-Object System.Collections.ArrayList
$notes = New-Object System.Collections.ArrayList

function Say([string]$m) { Write-Output $m }
function Fail([string]$m) { Say ('[FAIL] ' + $m); [void]$failReasons.Add($m) }
function Warn([string]$m) { Say ('[warn] ' + $m); [void]$notes.Add($m) }
function Fmt([object]$v, [int]$n = 2) {
    if ($null -eq $v) { return 'n/a' }
    return [math]::Round([double]$v, $n).ToString([cultureinfo]::InvariantCulture)
}

function Get-Slope([double[]]$xs, [double[]]$ys) {
    $n = $xs.Count
    if ($n -lt 2) { return $null }
    $sx = 0.0; $sy = 0.0; $sxx = 0.0; $sxy = 0.0
    for ($i = 0; $i -lt $n; $i++) {
        $sx += $xs[$i]; $sy += $ys[$i]
        $sxx += $xs[$i] * $xs[$i]; $sxy += $xs[$i] * $ys[$i]
    }
    $den = $n * $sxx - $sx * $sx
    if ([math]::Abs($den) -lt 1e-12) { return $null }
    return ($n * $sxy - $sx * $sy) / $den
}

function Get-Pctl([double[]]$vals, [double]$p) {
    if ($vals.Count -eq 0) { return $null }
    $s = @($vals | Sort-Object)
    $idx = [math]::Ceiling($p * $s.Count) - 1
    if ($idx -lt 0) { $idx = 0 }
    if ($idx -ge $s.Count) { $idx = $s.Count - 1 }
    return $s[$idx]
}

function Test-Tcp([int]$p, [int]$timeoutMs = 800) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect('127.0.0.1', $p, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($timeoutMs)) { return $false }
        $c.EndConnect($ar)
        return $true
    } catch { return $false }
    finally { $c.Close() }
}

function Get-ProcSnap([int]$procId) {
    try {
        $p = Get-Process -Id $procId -ErrorAction Stop
        return [pscustomobject]@{
            alive   = $true
            cpu     = [double]$p.TotalProcessorTime.TotalSeconds
            privMb  = [double]$p.PrivateMemorySize64 / 1MB
            wsMb    = [double]$p.WorkingSet64 / 1MB
            handles = [int]$p.HandleCount
            threads = [int]$p.Threads.Count
        }
    } catch {
        return [pscustomobject]@{ alive = $false; cpu = $null; privMb = $null; wsMb = $null; handles = $null; threads = $null }
    }
}

# 一次真实请求（经代理，curl -k：MITM CA 非系统信任，跳过证书校验不影响状态码与耗时口径）
function Invoke-SoakRequest([string]$Url, [int]$Port, [int]$TimeoutSec = 30) {
    $curlArgs = @(
        '--proxy', ('http://127.0.0.1:' + $Port),
        '--max-time', "$TimeoutSec",
        '-sS', '-k', '-o', 'NUL',
        '-w', '%{http_code},%{time_total}',
        '-H', 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36',
        $Url
    )
    $raw = & curl.exe @curlArgs 2>&1
    $codeExit = $LASTEXITCODE
    $text = (@($raw | ForEach-Object { $_.ToString() }) -join "`n").Trim()
    $m = [regex]::Matches($text, '([0-9]{3}),([0-9]+(?:\.[0-9]+)?)')
    $httpCode = $null; $timeTotal = $null
    if ($m.Count -gt 0) {
        $last = $m[$m.Count - 1]
        $httpCode = [int]$last.Groups[1].Value
        $timeTotal = [double]$last.Groups[2].Value
    }
    $err = if ($codeExit -ne 0) { $text } else { '' }
    return [pscustomobject]@{ code = $httpCode; time = $timeTotal; code_exit = $codeExit; error = $err }
}

# ---------------------------------------------------------------- 环境预检
if (-not (Test-Path -LiteralPath $Exe)) { Say ('SOAK=ENV_MISSING 二进制不存在：' + $Exe); exit 2 }
$exeItem = Get-Item -LiteralPath $Exe
$sha = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash.ToLowerInvariant()
Say ('exe=' + $Exe)
Say ('exe_sha256=' + $sha + '  mtime=' + $exeItem.LastWriteTime.ToString('o'))
if (Test-Tcp $Port 500) { Say ('SOAK=ENV_MISSING 端口 ' + $Port + ' 已有监听，先确认是否别的实例'); exit 2 }
if (-not (Test-Path -LiteralPath (Join-Path $SandboxSrc 'cfg\config.json'))) { Say ('SOAK=ENV_MISSING 沙箱模板缺 cfg\config.json：' + $SandboxSrc); exit 2 }
if (-not (Test-Path -LiteralPath (Join-Path $SandboxSrc 'data'))) { Say ('SOAK=ENV_MISSING 沙箱模板缺 data：' + $SandboxSrc); exit 2 }

# ---------------------------------------------------------------- 沙箱副本（cfg + data 都是新副本）
$sandbox = Join-Path $OutDir '_sandbox'
$swCopy = [Diagnostics.Stopwatch]::StartNew()
New-Item -ItemType Directory -Force -Path $sandbox | Out-Null
Copy-Item -LiteralPath (Join-Path $SandboxSrc 'cfg') -Destination (Join-Path $sandbox 'cfg') -Recurse -Force
Copy-Item -LiteralPath (Join-Path $SandboxSrc 'data') -Destination (Join-Path $sandbox 'data') -Recurse -Force
$swCopy.Stop()
Say ('sandbox=' + $sandbox + '  copy=' + [math]::Round($swCopy.Elapsed.TotalSeconds, 1) + 's')
$cfgPortInFile = $null
try { $cfgObj = (Get-Content -LiteralPath (Join-Path $sandbox 'cfg\config.json') -Encoding UTF8 -Raw) | ConvertFrom-Json; $cfgPortInFile = [int]$cfgObj.proxy.port } catch { $cfgPortInFile = $null }
Say ('cfg proxy.port=' + $cfgPortInFile + '（运行时用 --port ' + $Port + ' 覆盖）')

# ---------------------------------------------------------------- 启动（自记 PID）
# 注意：清 env 必须用 $env:X = $null（PowerShell 真删）；[Environment]::SetEnvironmentVariable($k,$null,'Process')
# 在本机会把变量留成空串，rustls-native-certs 会把空 SSL_CERT_FILE 当路径读 → 系统根证书为空 → MITM 出站 TLS 全 502。
$oldCfg = $env:ZEN_PLUS_CONFIG_DIR
$oldData = $env:ZEN_PLUS_DATA_DIR
$oldHttpProxy = $env:HTTP_PROXY
$oldHttpsProxy = $env:HTTPS_PROXY
$oldAllProxy = $env:ALL_PROXY
$oldHttpProxyLc = $env:http_proxy
$oldHttpsProxyLc = $env:https_proxy
$oldAllProxyLc = $env:all_proxy
$oldSslCertFile = $env:SSL_CERT_FILE
$env:ZEN_PLUS_CONFIG_DIR = (Join-Path $sandbox 'cfg')
$env:ZEN_PLUS_DATA_DIR = (Join-Path $sandbox 'data')
$env:HTTP_PROXY = $null
$env:HTTPS_PROXY = $null
$env:ALL_PROXY = $null
$env:http_proxy = $null
$env:https_proxy = $null
$env:all_proxy = $null
$env:SSL_CERT_FILE = $null

$procId = -1
$startTime = $null
$startupSec = $null
$ruleCount = $null
$listCount = $null
$ruleLine = ''
try {
    $proc = Start-Process -FilePath $Exe -ArgumentList @('--headless', '--port', "$Port") `
        -WorkingDirectory $sandbox -PassThru `
        -RedirectStandardOutput $outLog -RedirectStandardError $errLog
    $procId = $proc.Id
    $startTime = (Get-Process -Id $procId -ErrorAction Stop).StartTime
    $pie = [pscustomobject]@{
        ts = (Get-Date).ToString('o'); pid = $procId; start = $startTime.ToString('o')
        port = $Port; exe = $Exe; sha256 = $sha
    }
    ($pie | ConvertTo-Json -Compress) | Set-Content -LiteralPath $pidFile -Encoding utf8
    Say ('pid=' + $procId + ' start=' + $startTime.ToString('o') + ' port=' + $Port)

    $swStartup = [Diagnostics.Stopwatch]::StartNew()
    $ready = $false
    while ($swStartup.Elapsed.TotalSeconds -lt $StartupTimeoutSec) {
        $aliveNow = Get-ProcSnap $procId
        if (-not $aliveNow.alive) {
            $tail = if (Test-Path -LiteralPath $errLog) { (Get-Content -LiteralPath $errLog -Encoding UTF8 -Tail 10 | Out-String) } else { '' }
            throw ('进程启动后提前退出；stderr tail：' + $tail)
        }
        if (Test-Path -LiteralPath $outLog) {
            $outTxt = Get-Content -LiteralPath $outLog -Encoding UTF8 -Raw -ErrorAction SilentlyContinue
            if ($outTxt -match ('listening on 127\.0\.0\.1:' + $Port)) { $ready = $true; break }
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw ('等待监听超时 ' + $StartupTimeoutSec + 's') }
    $startupSec = [math]::Round($swStartup.Elapsed.TotalSeconds, 1)
    Say ('ready: listening on 127.0.0.1:' + $Port + '  startup=' + $startupSec + 's')

    # 从应用日志解析本次启动的规则条数/启用列表数（优先匹配本次端口那条，避免命中旧副本日志）
    $appLog = Join-Path $sandbox 'data\logs\zen-plus-rs.log'
    if (Test-Path -LiteralPath $appLog) {
        $hit = Select-String -LiteralPath $appLog -Pattern ('代理启动完成：监听 127\.0\.0\.1:' + $Port) -Encoding UTF8 | Select-Object -Last 1
        if (-not $hit) { $hit = Select-String -LiteralPath $appLog -Pattern '代理启动完成' -Encoding UTF8 | Select-Object -Last 1 }
        if ($hit) {
            $ruleLine = $hit.Line.Trim()
            if ($ruleLine -match '规则\s+(\d+)\s+条') { $ruleCount = [int]$Matches[1] }
            if ($ruleLine -match '启用列表\s+(\d+)\s+个') { $listCount = [int]$Matches[1] }
        }
    }
    if ($ruleCount) { Say ('rules=' + $ruleCount + ' lists=' + $listCount) } else { Warn '启动日志未捕获到规则条数' }

    # ------------------------------------------------------------ 采样 + 请求
    Set-Content -LiteralPath $soakCsv -Value 'ts_iso,elapsed_s,pid,alive,port_ok,private_mb,working_set_mb,handles,threads,cpu_total_s,cpu_pct,note' -Encoding utf8
    Set-Content -LiteralPath $reqCsv -Value 'ts_iso,elapsed_s,url,http_code,time_total_s,curl_exit,error' -Encoding utf8

    $samples = New-Object System.Collections.ArrayList
    $reqs = New-Object System.Collections.ArrayList
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $dur = [double]$Minutes * 60
    $nextSampleAt = 0.0
    $nextTrafficAt = 60.0
    $sampPrevCpu = $null
    $sampPrevElapsed = $null
    $died = $false
    $diedAt = $null
    $exitCode = $null
    $portCheckCounter = 0

    while ($true) {
        $elapsed = $sw.Elapsed.TotalSeconds
        if ($elapsed -ge $dur) { break }

        if ($elapsed -ge $nextSampleAt) {
            $snap = Get-ProcSnap $procId
            $cpuPct = $null
            if ($snap.alive -and ($null -ne $snap.cpu)) {
                if ($null -ne $sampPrevCpu) {
                    $dCpu = $snap.cpu - $sampPrevCpu
                    $dT = $elapsed - $sampPrevElapsed
                    if ($dT -gt 0) { $cpuPct = ($dCpu / $dT) / $cores * 100.0 }
                }
                $sampPrevCpu = $snap.cpu
            }
            $sampPrevElapsed = $elapsed
            $portOk = if ($snap.alive) { Test-Tcp $Port 800 } else { $false }
            $rowNote = ''
            if ($elapsed -lt 0.6) { $rowNote = 'start' }
            $privTxt = if ($null -eq $snap.privMb) { '' } else { Fmt $snap.privMb 2 }
            $wsTxt = if ($null -eq $snap.wsMb) { '' } else { Fmt $snap.wsMb 2 }
            $cpuTotTxt = if ($null -eq $snap.cpu) { '' } else { Fmt $snap.cpu 3 }
            $cpuPctTxt = if ($null -eq $cpuPct) { '' } else { Fmt $cpuPct 2 }
            $row = [pscustomobject]@{
                ts_iso = (Get-Date).ToString('o'); elapsed_s = [math]::Round($elapsed, 2); pid = $procId
                alive = [int]$snap.alive; port_ok = [int][bool]$portOk
                private_mb = $snap.privMb; working_set_mb = $snap.wsMb; handles = $snap.handles; threads = $snap.threads
                cpu_total_s = $snap.cpu; cpu_pct = if ($null -eq $cpuPct) { $null } else { [math]::Round($cpuPct, 2) }; note = $rowNote
            }
            [void]$samples.Add($row)
            ('{0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10},{11}' -f $row.ts_iso, ([math]::Round($elapsed, 2)), $row.pid, $row.alive, $row.port_ok,
                $privTxt, $wsTxt, $(if ($null -eq $row.handles) { '' } else { $row.handles }), $(if ($null -eq $row.threads) { '' } else { $row.threads }),
                $cpuTotTxt, $cpuPctTxt, $row.note) | Add-Content -LiteralPath $soakCsv -Encoding utf8
            if (-not $snap.alive) {
                $died = $true
                $diedAt = $elapsed
                try { if ($proc.HasExited) { $exitCode = $proc.ExitCode } } catch { }
                break
            }
            $nextSampleAt = $elapsed + $IntervalSec
        }

        if ((-not $died) -and ($elapsed -ge $nextTrafficAt) -and ($elapsed -lt $dur)) {
            foreach ($u in $urls) {
                $r = Invoke-SoakRequest $u $Port 30
                $errTxt = if ($r.error) { ($r.error -replace ',', ';') } else { '' }
                $codeTxt = if ($null -eq $r.code) { '000' } else { $r.code }
                $timeTxt = if ($null -eq $r.time) { '' } else { Fmt $r.time 4 }
                $rrow = [pscustomobject]@{
                    ts_iso = (Get-Date).ToString('o'); elapsed_s = [math]::Round($sw.Elapsed.TotalSeconds, 2); url = $u
                    http_code = $r.code; time_total_s = $r.time; curl_exit = $r.code_exit; error = $r.error
                }
                [void]$reqs.Add($rrow)
                ('{0},{1},{2},{3},{4},{5},{6}' -f $rrow.ts_iso, ([math]::Round($rrow.elapsed_s, 2)), $rrow.url, $codeTxt, $timeTxt, $rrow.curl_exit, $errTxt) |
                    Add-Content -LiteralPath $reqCsv -Encoding utf8
            }
            $nextTrafficAt = $nextTrafficAt + 60.0
        }

        Start-Sleep -Milliseconds 500
    }
    $sw.Stop()

    # 收尾前再取一帧（note=end）
    $snapEnd = Get-ProcSnap $procId
    $endPortOk = if ($snapEnd.alive) { [int][bool](Test-Tcp $Port 800) } else { 0 }
    $endPrivTxt = if ($null -eq $snapEnd.privMb) { '' } else { Fmt $snapEnd.privMb 2 }
    $endWsTxt = if ($null -eq $snapEnd.wsMb) { '' } else { Fmt $snapEnd.wsMb 2 }
    $endCpuTxt = if ($null -eq $snapEnd.cpu) { '' } else { Fmt $snapEnd.cpu 3 }
    $endRow = [pscustomobject]@{
        ts_iso = (Get-Date).ToString('o'); elapsed_s = [math]::Round($sw.Elapsed.TotalSeconds, 2); pid = $procId
        alive = [int]$snapEnd.alive; port_ok = $endPortOk
        private_mb = $snapEnd.privMb; working_set_mb = $snapEnd.wsMb; handles = $snapEnd.handles; threads = $snapEnd.threads
        cpu_total_s = $snapEnd.cpu; cpu_pct = $null; note = 'end'
    }
    [void]$samples.Add($endRow)
    ('{0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10},{11}' -f $endRow.ts_iso, ([math]::Round($endRow.elapsed_s, 2)), $endRow.pid, $endRow.alive, $endRow.port_ok,
        $endPrivTxt, $endWsTxt, $(if ($null -eq $endRow.handles) { '' } else { $endRow.handles }), $(if ($null -eq $endRow.threads) { '' } else { $endRow.threads }),
        $endCpuTxt, '', $endRow.note) | Add-Content -LiteralPath $soakCsv -Encoding utf8

    # ------------------------------------------------------------ 停止（仅按自记 PID；先核对 PID+启动时间）
    $stopped = 'already-exited'
    if ($snapEnd.alive) {
        $nowProc = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if ($null -eq $nowProc) {
            $stopped = 'gone-before-stop'
        } elseif ([math]::Abs(($nowProc.StartTime - $startTime).TotalSeconds) -gt 2) {
            Warn ('PID ' + $procId + ' 启动时间与记录不一致，疑似 PID 复用，拒绝按该 PID 终止')
            Fail 'PID 复用异常：未按记录 PID 收尾'
            $stopped = 'pid-reuse-refused'
        } else {
            Stop-Process -Id $procId -ErrorAction Stop
            $waitStop = [Diagnostics.Stopwatch]::StartNew()
            while ($waitStop.Elapsed.TotalSeconds -lt 15) {
                if ($null -eq (Get-Process -Id $procId -ErrorAction SilentlyContinue)) { break }
                Start-Sleep -Milliseconds 250
            }
            if ($null -ne (Get-Process -Id $procId -ErrorAction SilentlyContinue)) {
                Stop-Process -Id $procId -Force -ErrorAction Stop
                Start-Sleep -Milliseconds 1000
            }
            $still = Get-Process -Id $procId -ErrorAction SilentlyContinue
            $stopped = if ($null -eq $still) { 'stopped' } else { 'stop-failed' }
            if ($null -ne $still) { Fail '按 PID 停止失败（进程仍在）' }
        }
    }
    Say ('stop=' + $stopped + '（仅 PID ' + $procId + '；端口仍监听=' + (Test-Tcp $Port 500) + '）')

    # ------------------------------------------------------------ 汇总
    $warmup = [math]::Min(120.0, [math]::Max(20.0, $dur / 4.0))
    $aliveAll = -not $died
    if ($died) { Fail ('进程在 ' + [math]::Round($diedAt, 1) + 's 退出（exit=' + $exitCode + '）') }

    $aliveSamples = @($samples | Where-Object { $_.alive -eq 1 -and $null -ne $_.private_mb })
    if ($aliveSamples.Count -lt 1) { Fail '没有任何有效存活采样'; $aliveSamples = @() }
    $warm = @($aliveSamples | Where-Object { $_.elapsed_s -ge $warmup })
    if ($warm.Count -lt 2) { $warm = $aliveSamples }
    $first = $aliveSamples | Select-Object -First 1
    $last = $aliveSamples | Select-Object -Last 1

    $memStart = $first.private_mb; $memEnd = $last.private_mb
    $wsStart = $first.working_set_mb; $wsEnd = $last.working_set_mb
    $hStart = $first.handles; $hEnd = $last.handles
    $memDelta = if ($null -ne $memStart -and $null -ne $memEnd) { $memEnd - $memStart } else { $null }
    $memSlope = Get-Slope ([double[]]@($warm | ForEach-Object { [double]$_.elapsed_s / 60.0 })) ([double[]]@($warm | ForEach-Object { [double]$_.private_mb }))
    $wsSlope = Get-Slope ([double[]]@($warm | ForEach-Object { [double]$_.elapsed_s / 60.0 })) ([double[]]@($warm | ForEach-Object { [double]$_.working_set_mb }))
    $hSlope = Get-Slope ([double[]]@($warm | ForEach-Object { [double]$_.elapsed_s / 60.0 })) ([double[]]@($warm | ForEach-Object { [double]$_.handles }))
    $memPeak = ($aliveSamples | ForEach-Object { [double]$_.private_mb } | Measure-Object -Maximum).Maximum
    $wsPeak = ($aliveSamples | ForEach-Object { [double]$_.working_set_mb } | Measure-Object -Maximum).Maximum

    $cpuVals = @($aliveSamples | Where-Object { $null -ne $_.cpu_total_s })
    $cpuFirst = if ($cpuVals.Count -gt 0) { [double]$cpuVals[0].cpu_total_s } else { $null }
    $cpuLast = if ($cpuVals.Count -gt 0) { [double]$cpuVals[$cpuVals.Count - 1].cpu_total_s } else { $null }
    $cpuTotalRun = if ($null -ne $cpuFirst -and $null -ne $cpuLast) { $cpuLast - $cpuFirst } else { $null }
    $cpuAvg = $null
    if ($cpuVals.Count -ge 2) {
        $wallCpu = [double]$cpuVals[$cpuVals.Count - 1].elapsed_s - [double]$cpuVals[0].elapsed_s
        if ($wallCpu -gt 0) { $cpuAvg = ((($cpuLast - $cpuFirst) / $wallCpu) / $cores) * 100.0 }
    }
    $cpuPcts = @($aliveSamples | ForEach-Object { $_.cpu_pct } | Where-Object { $null -ne $_ })
    $cpuPeak = if ($cpuPcts.Count -gt 0) { ($cpuPcts | Measure-Object -Maximum).Maximum } else { $null }

    $portFails = @($aliveSamples | Where-Object { $_.port_ok -ne 1 })
    $maxPortStreak = 0; $curStreak = 0
    foreach ($s in $aliveSamples) { if ($s.port_ok -ne 1) { $curStreak++; if ($curStreak -gt $maxPortStreak) { $maxPortStreak = $curStreak } } else { $curStreak = 0 } }

    $reqTotal = $reqs.Count
    $okReqs = @($reqs | Where-Object { ($null -ne $_.http_code) -and ([int]$_.http_code -ge 200) -and ([int]$_.http_code -lt 400) -and ($_.curl_exit -eq 0) })
    $successRate = if ($reqTotal -gt 0) { 100.0 * $okReqs.Count / $reqTotal } else { $null }
    $lat = @($okReqs | ForEach-Object { [double]$_.time_total_s })
    $p50 = Get-Pctl $lat 0.50; $p95 = Get-Pctl $lat 0.95; $p99 = Get-Pctl $lat 0.99
    $latTxt = 'n/a（无成功请求）'
    if ($lat.Count -gt 0) {
        $latTxt = 'P50 ' + (Fmt ([double]$p50 * 1000.0) 1) + ' ms，P95 ' + (Fmt ([double]$p95 * 1000.0) 1) + ' ms，P99 ' + (Fmt ([double]$p99 * 1000.0) 1) + ' ms'
    }
    $maxReqStreak = 0; $curRStreak = 0
    $failReqs = 0
    foreach ($r in $reqs) {
        $isOk = ($null -ne $r.http_code) -and ([int]$r.http_code -ge 200) -and ([int]$r.http_code -lt 400) -and ($r.curl_exit -eq 0)
        if (-not $isOk) { $curRStreak++; if ($curRStreak -gt $maxReqStreak) { $maxReqStreak = $curRStreak }; $failReqs++ } else { $curRStreak = 0 }
    }

    # 判据
    if ($reqTotal -lt 1) { Fail '本次运行没有发出任何真实请求（流量阶段未执行）' }
    elseif ($null -eq $successRate -or $successRate -lt 99.0) { Fail ('请求成功率 ' + (Fmt $successRate 2) + '% < 99%') }
    if ($null -eq $memSlope) { Fail '私有内存斜率不可计算（样本不足）' }
    elseif ($memSlope -ge 0.5) { Fail ('私有内存斜率 ' + (Fmt $memSlope 3) + ' MB/min ≥ 0.5') }
    $handleGrowth = if ($null -ne $hStart -and $null -ne $hEnd) { [int]$hEnd - [int]$hStart } else { $null }
    $monoSteps = 0; $steps = 0; $hPrev = $null
    foreach ($s in $warm) { if ($null -ne $hPrev) { $steps++; if ($s.handles -gt $hPrev) { $monoSteps++ } }; $hPrev = $s.handles }
    $monoFrac = if ($steps -gt 0) { [double]$monoSteps / $steps } else { 0 }
    $handleFail = ($null -ne $hSlope) -and ($hSlope -gt 0.5) -and ($null -ne $handleGrowth) -and ($handleGrowth -gt 10)
    if ($handleFail) { Fail ('句柄呈增长趋势：回归斜率 ' + (Fmt $hSlope 2) + '/min，净增 ' + $handleGrowth) }
    if ($maxPortStreak * $IntervalSec -gt 30) { Fail ('端口连续不可连 ' + ($maxPortStreak * $IntervalSec) + 's') }

    $verdict = if ($failReasons.Count -eq 0) { 'PASS' } else { 'FAIL' }

    # 5 分钟粒度视图
    $gridRows = New-Object System.Collections.ArrayList
    $bucket = 300.0   # 5 分钟一格
    $maxT = if ($last) { [double]$last.elapsed_s } else { 0 }
    $b = 0.0
    while ($b -lt [math]::Max(1.0, $maxT)) {
        $lo = $b; $hi = $b + $bucket
        $bSamples = @($aliveSamples | Where-Object { $_.elapsed_s -ge $lo -and $_.elapsed_s -lt $hi })
        $bReqs = @($reqs | Where-Object { $_.elapsed_s -ge $lo -and $_.elapsed_s -lt $hi })
        if ($bSamples.Count -gt 0) {
            $lastS = $bSamples | Select-Object -Last 1
            $bCpu = @($bSamples | ForEach-Object { $_.cpu_pct } | Where-Object { $null -ne $_ })
            $bCpuAvg = if ($bCpu.Count -gt 0) { ($bCpu | Measure-Object -Average).Average } else { $null }
            $bOk = @($bReqs | Where-Object { ($null -ne $_.http_code) -and ([int]$_.http_code -ge 200) -and ([int]$_.http_code -lt 400) -and ($_.curl_exit -eq 0) })
            $bPortFail = @($bSamples | Where-Object { $_.port_ok -ne 1 }).Count
            [void]$gridRows.Add([pscustomobject]@{
                    minute = ('{0}-{1}min' -f ([int]($lo / 60)), ([int]($hi / 60)))
                    priv = $lastS.private_mb; ws = $lastS.working_set_mb; handles = $lastS.handles; threads = $lastS.threads
                    cpu_avg = $bCpuAvg; port_fail = $bPortFail; req_ok = $bOk.Count; req_total = $bReqs.Count
                })
        }
        $b += $bucket
    }

    $runSec = if ($last) { [double]$last.elapsed_s } else { 0 }

    # 写 summary.md
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('# soak summary — ' + $stamp)
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| 项 | 值 |')
    [void]$sb.AppendLine('|---|---|')
    [void]$sb.AppendLine('| exe | `' + $Exe + '` |')
    [void]$sb.AppendLine('| exe sha256 | `' + $sha + '` |')
    [void]$sb.AppendLine('| pid（唯一被终止） | ' + $procId + ' |')
    [void]$sb.AppendLine('| 端口 | ' + $Port + ' |')
    [void]$sb.AppendLine('| 沙箱新副本 | `' + $sandbox + '` |')
    [void]$sb.AppendLine('| 启动耗时 | ' + (Fmt $startupSec 1) + ' s |')
    [void]$sb.AppendLine('| 规则条数（启动日志） | ' + (Fmt $ruleCount 0) + ' 条 / 启用列表 ' + (Fmt $listCount 0) + ' 个 |')
    [void]$sb.AppendLine('| 计划 | ' + $Minutes + ' min；采样 ' + $IntervalSec + 's；请求每 60s 一组（' + $urls.Count + ' URL） |')
    [void]$sb.AppendLine('| 实测时长 | ' + (Fmt $runSec 1) + ' s |')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 首尾 / 斜率 / CPU / 请求')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| 指标 | 首 | 尾 | Δ / 斜率 |')
    [void]$sb.AppendLine('|---|---|---|---|')
    [void]$sb.AppendLine('| 私有内存 MB | ' + (Fmt $memStart 2) + ' | ' + (Fmt $memEnd 2) + ' | Δ ' + (Fmt $memDelta 2) + ' MB；斜率 ' + (Fmt $memSlope 3) + ' MB/min（预热 ' + $warmup + 's 后线性回归） |')
    [void]$sb.AppendLine('| 工作集 MB | ' + (Fmt $wsStart 2) + ' | ' + (Fmt $wsEnd 2) + ' | Δ ' + (Fmt (($wsEnd) - ($wsStart)) 2) + ' MB；斜率 ' + (Fmt $wsSlope 3) + ' MB/min |')
    [void]$sb.AppendLine('| 句柄 | ' + (Fmt $hStart 0) + ' | ' + (Fmt $hEnd 0) + ' | 净增 ' + (Fmt $handleGrowth 0) + '；回归 ' + (Fmt $hSlope 2) + '/min；递增步占比 ' + (Fmt $monoFrac 3) + ' |')
    [void]$sb.AppendLine('| 线程 | ' + (Fmt $first.threads 0) + ' | ' + (Fmt $last.threads 0) + ' | ' + (Fmt (($last.threads) - ($first.threads)) 0) + ' |')
    [void]$sb.AppendLine('| CPU 累计 s | ' + (Fmt $cpuFirst 2) + ' | ' + (Fmt $cpuLast 2) + ' | 全程 ' + (Fmt $cpuTotalRun 2) + 's；均值 ' + (Fmt $cpuAvg 3) + '%（' + $cores + ' 核）；峰值 ' + (Fmt $cpuPeak 2) + '% |')
    [void]$sb.AppendLine('| 峰值 MB | 私有 ' + (Fmt $memPeak 2) + ' | 工作集 ' + (Fmt $wsPeak 2) + ' | — |')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 请求结果（' + $urls.Count + ' URL × 每 60s）')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('- 请求总数：' + $reqTotal + '，成功（2xx/3xx 且 curl 退出 0）：' + $okReqs.Count + '，成功率：' + (Fmt $successRate 2) + '%')
    [void]$sb.AppendLine('- 延迟（成功请求）：' + $latTxt)
    [void]$sb.AppendLine('- 失败请求：' + $failReqs + '；最大连续失败 ' + $maxReqStreak + ' 个')
    [void]$sb.AppendLine('- 端口不可连采样：' + $portFails.Count + ' 次；最长连续 ' + ($maxPortStreak * $IntervalSec) + 's')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 5 分钟粒度视图')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| 分钟段 | 私有MB | 工作集MB | 句柄 | 线程 | CPU均值% | 端口失败采样 | 请求成功/总数 |')
    [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|')
    foreach ($g in $gridRows) {
        [void]$sb.AppendLine('| ' + $g.minute + ' | ' + (Fmt $g.priv 2) + ' | ' + (Fmt $g.ws 2) + ' | ' + (Fmt $g.handles 0) + ' | ' + (Fmt $g.threads 0) + ' | ' + (Fmt $g.cpu_avg 2) + ' | ' + $g.port_fail + ' | ' + $g.req_ok + '/' + $g.req_total + ' |')
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## 判据与结论')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('- 判据：进程全程存活 ∧ 请求成功率 ≥99% ∧ 私有内存斜率 <0.5 MB/min ∧ 句柄非单调增长（回归斜率 >0.5/min 且净增 >10 判增长趋势）')
    [void]$sb.AppendLine('- 进程存活：' + $(if ($aliveAll) { '是（全程存活；收尾按 PID ' + $procId + ' 停止=' + $stopped + '）' } else { '否（' + (Fmt $diedAt 1) + 's 退出）' }))
    [void]$sb.AppendLine('- 请求成功率：' + (Fmt $successRate 2) + '%（' + $okReqs.Count + '/' + $reqTotal + '）')
    [void]$sb.AppendLine('- 私有内存斜率：' + (Fmt $memSlope 3) + ' MB/min')
    [void]$sb.AppendLine('- 句柄趋势：' + $(if ($handleFail) { '增长趋势（FAIL）' } else { '非单调增长' }))
    [void]$sb.AppendLine('')
    if ($failReasons.Count -gt 0) {
        [void]$sb.AppendLine('### FAIL 原因')
        foreach ($f in $failReasons) { [void]$sb.AppendLine('- ' + $f) }
        [void]$sb.AppendLine('')
    }
    if ($notes.Count -gt 0) {
        [void]$sb.AppendLine('### 异常/注意')
        foreach ($n in $notes) { [void]$sb.AppendLine('- ' + $n) }
        [void]$sb.AppendLine('')
    }
    [void]$sb.AppendLine('SOAK=' + $verdict + ' ' + $(if ($failReasons.Count -gt 0) { ($failReasons -join '; ') } else { '进程存活 ∧ 成功率≥99% ∧ 内存斜率<0.5MB/min ∧ 句柄非增长趋势' }))
    Set-Content -LiteralPath $sumMd -Value $sb.ToString() -Encoding utf8

    Write-Output ''
    $gridRows | Format-Table -AutoSize | Out-String -Width 220 | Write-Output
    Say ('csv=' + $soakCsv)
    Say ('requests=' + $reqCsv)
    Say ('summary=' + $sumMd)
    Say ('rules=' + (Fmt $ruleCount 0) + ' lists=' + (Fmt $listCount 0) + ' pid=' + $procId + ' startup=' + (Fmt $startupSec 1) + 's')
    Say ('mem_slope=' + (Fmt $memSlope 3) + 'MB/min  handle_delta=' + (Fmt $handleGrowth 0) + '  success=' + (Fmt $successRate 2) + '%  port_fail=' + $portFails.Count)
    Say ('SOAK=' + $verdict + ' ' + $(if ($failReasons.Count -gt 0) { ($failReasons -join '; ') } else { 'all criteria passed' }))
    if ($verdict -eq 'PASS') { exit 0 } else { exit 1 }
}
finally {
    # 异常路径兜底：只按自记 PID 收尾，绝不让被测进程残留
    if ($procId -gt 0) {
        $still = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if ($null -ne $still) {
            try {
                $rec = $null
                if (Test-Path -LiteralPath $pidFile) { $rec = (Get-Content -LiteralPath $pidFile -Raw | ConvertFrom-Json) }
                $okToKill = $true
                if ($rec -and $rec.start) { $okToKill = ([math]::Abs(($still.StartTime - [datetime]$rec.start).TotalSeconds) -le 2) }
                if ($okToKill) {
                    Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                    Say ('[cleanup] 已按 PID ' + $procId + ' 停止残留进程')
                } else {
                    Say ('[cleanup][FAIL] PID ' + $procId + ' 启动时间不符，拒绝按该 PID 终止')
                }
            } catch { Say ('[cleanup][warn] 收尾异常：' + $_.Exception.Message) }
        }
    }
    if ($null -ne $oldCfg) { $env:ZEN_PLUS_CONFIG_DIR = $oldCfg }
    if ($null -ne $oldData) { $env:ZEN_PLUS_DATA_DIR = $oldData }
    if ($null -ne $oldHttpProxy) { $env:HTTP_PROXY = $oldHttpProxy }
    if ($null -ne $oldHttpsProxy) { $env:HTTPS_PROXY = $oldHttpsProxy }
    if ($null -ne $oldAllProxy) { $env:ALL_PROXY = $oldAllProxy }
    if ($null -ne $oldHttpProxyLc) { $env:http_proxy = $oldHttpProxyLc }
    if ($null -ne $oldHttpsProxyLc) { $env:https_proxy = $oldHttpsProxyLc }
    if ($null -ne $oldAllProxyLc) { $env:all_proxy = $oldAllProxyLc }
    if ($null -ne $oldSslCertFile) { $env:SSL_CERT_FILE = $oldSslCertFile }
}
