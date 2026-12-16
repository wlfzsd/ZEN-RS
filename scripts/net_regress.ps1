# theme=net-regress status=active date=2026-12-11
# 网络层回归编排：起指定 zen-plus-rs.exe（沙箱 config/data + 固定端口），跑 N 次 h2 帧级探针，
# 无论成功失败都按记录 PID 精准终止。不读写系统代理/PAC（headless 模式只跑代理监听）。
# 不删除任何文件：日志由 Start-Process 重定向自行覆盖，逐次 JSON 带唯一 tag。
#
# 用法：
#   pwsh -NoProfile -File net_regress.ps1 -Action exe -Exe <路径> -Tag <标签> [-Count 10] [-Port 19413]
#         [-Mode normal|priority] [-ConfigJson <config路径>] [-CfgDir <目录>] [-DataDir <目录>] [-OutDir <目录>]
#   pwsh -NoProfile -File net_regress.ps1 -Action stop -ProcessId <PID>
# 输出：<OutDir>\<Tag>-NN.json（逐次探针结果）+ <OutDir>\<Tag>_summary.json（成功率/六项逐项计数）
param(
    [Parameter(Mandatory = $true)][string]$Action,
    [string]$Exe,
    [string]$Tag,
    [int]$Count = 10,
    [int]$Port = 19413,
    [string]$Mode = "normal",
    [string]$ConfigJson,
    [string]$CfgDir,
    [string]$DataDir,
    [string]$OutDir,
    [int]$ProcessId = 0,
    [string]$Url = "https://tls.peet.ws/api/all"
)
$ErrorActionPreference = 'Stop'
$sbRoot = 'E:\zen-smoke\netregress-20261211'
$probe = Join-Path $PSScriptRoot 'net_h2_frame_probe.py'
if (-not $OutDir) { $OutDir = Join-Path $sbRoot 'out' }
if (-not $CfgDir) { $CfgDir = Join-Path $sbRoot ('cfg-' + $Tag) }
if (-not $DataDir) { $DataDir = Join-Path $sbRoot ('data-' + $Tag) }
New-Item -ItemType Directory -Force -Path $OutDir, $CfgDir, $DataDir | Out-Null

function Wait-Listening([string]$stdoutFile, $proc) {
    for ($i = 0; $i -lt 80; $i++) {
        Start-Sleep -Milliseconds 500
        $t = Get-Content $stdoutFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if ($t -match 'listening on 127\.0\.0\.1:(\d+)') { return [int]$Matches[1] }
        if ($proc.HasExited) { return -1 }
    }
    return -2
}

function Stop-ByPid([int]$targetPid) {
    $p = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
    if ($null -eq $p) { return "already_gone" }
    Stop-Process -Id $targetPid -Force
    Start-Sleep -Milliseconds 600
    if (Get-Process -Id $targetPid -ErrorAction SilentlyContinue) { return "still_alive" }
    return "killed"
}

if ($Action -eq 'stop') {
    if ($ProcessId -le 0) { throw "stop 需要 -ProcessId" }
    $r = Stop-ByPid $ProcessId
    "STOP pid=$ProcessId result=$r"
    exit 0
}

if ($Action -ne 'exe') { throw "未知 Action：$Action（只支持 exe|stop）" }
if (-not $Exe -or -not $Tag) { throw "exe 模式需要 -Exe 与 -Tag" }
if (-not (Test-Path -LiteralPath $Exe)) { throw "exe 不存在：$Exe" }

# 配置：给了 ConfigJson 就拷进 CfgDir/config.json；否则该目录已有 config.json 就沿用，没有才写最小配置
if ($ConfigJson) {
    if (-not (Test-Path -LiteralPath $ConfigJson)) { throw "配置不存在：$ConfigJson" }
    Copy-Item -LiteralPath $ConfigJson -Destination (Join-Path $CfgDir 'config.json') -Force
} elseif (-not (Test-Path (Join-Path $CfgDir 'config.json'))) {
    $min = @'
{
  "filter": { "filterLists": [] },
  "certmanager": { "caInstalled": false },
  "proxy": { "port": 0, "pacPort": 0, "routing": { "mode": "blocklist", "appPaths": [] } },
  "updatePolicy": "automatic"
}
'@
    $min | Set-Content (Join-Path $CfgDir 'config.json') -Encoding UTF8 -NoNewline
}

$env:ZEN_PLUS_CONFIG_DIR = $CfgDir
$env:ZEN_PLUS_DATA_DIR = $DataDir
$env:ZEN_LOG_LEVEL = 'debug'
$stdout = Join-Path $OutDir ("$Tag.out.log")
$stderr = Join-Path $OutDir ("$Tag.err.log")

$proc = Start-Process -FilePath $Exe -ArgumentList '--headless', '--port', "$Port" -PassThru `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr
$startTime = (Get-Process -Id $proc.Id).StartTime
$ledger = Join-Path $OutDir 'proc_ledger.txt'
"PID=$($proc.Id) start=$startTime exe=$Exe tag=$Tag port=$Port log=$DataDir\logs" | Add-Content -LiteralPath $ledger -Encoding UTF8
"START PID=$($proc.Id) start=$startTime exe=$Exe tag=$Tag port=$Port"

$actualPort = Wait-Listening $stdout $proc
if ($actualPort -lt 0) {
    $err = Get-Content $stdout, $stderr -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    "START_FAIL code=$actualPort stdout+stderr=$err"
    $r = Stop-ByPid $proc.Id
    "CLEANUP pid=$($proc.Id) -> $r"
    exit 1
}
"LISTEN port=$actualPort (pid=$($proc.Id))"

$results = @()
try {
    for ($i = 1; $i -le $Count; $i++) {
        $tagI = "$Tag-" + $i.ToString('00')
        $started = Get-Date
        $raw = & python $probe "127.0.0.1:$actualPort" $Url $OutDir $tagI $Mode 2>&1 | Select-Object -Last 1
        $code = $LASTEXITCODE
        $obj = $null
        try { $obj = $raw | ConvertFrom-Json } catch { $obj = $null }
        $one = [PSCustomObject]@{
            i       = $i
            tag     = $tagI
            exit    = $code
            status  = if ($obj) { $obj.status } else { $null }
            error   = if ($obj) { $obj.error } else { "$raw" }
            elapsed = if ($obj) { $obj.elapsed_ms } else { $null }
            six     = if ($obj) { $obj.six } else { $null }
            secs    = [math]::Round(((Get-Date) - $started).TotalSeconds, 1)
        }
        $results += $one
        $line = if ($one.six) {
            "RUN $i exit=$($one.exit) status=$($one.status) all_six=$($one.six.all_six_match) " +
            "set=$($one.six.settings_match) win=$($one.six.window_increment_match) " +
            "pseudo=$($one.six.pseudo_header_order_match)/$($one.six.pseudo_header_order -join ',') " +
            "fields=$($one.six.regular_header_order_match)/$($one.six.regular_header_order -join ',') " +
            "pri=$($one.six.headers_priority_match) order=$($one.six.frame_order_match)"
        } else {
            "RUN $i exit=$($one.exit) status=$($one.status) error=$($one.error)"
        }
        $line
    }
} finally {
    $kill = Stop-ByPid $proc.Id
    "STOP pid=$($proc.Id) -> $kill"
}

# 汇总：逐项成功率
$summary = [PSCustomObject]@{
    tag            = $Tag
    exe            = $Exe
    exe_sha256     = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash
    mode           = $Mode
    count          = $Count
    ok_200         = @($results | Where-Object { $_.status -eq '200' }).Count
    all_six_match  = @($results | Where-Object { $_.six -and $_.six.all_six_match }).Count
    settings_match = @($results | Where-Object { $_.six -and $_.six.settings_match }).Count
    window_match   = @($results | Where-Object { $_.six -and $_.six.window_increment_match }).Count
    pseudo_match   = @($results | Where-Object { $_.six -and $_.six.pseudo_header_order_match }).Count
    fields_match   = @($results | Where-Object { $_.six -and $_.six.regular_header_order_match }).Count
    priority_match = @($results | Where-Object { $_.six -and $_.six.headers_priority_match }).Count
    order_match    = @($results | Where-Object { $_.six -and $_.six.frame_order_match }).Count
    akamai_seen    = @($results | Where-Object { $_.six } | ForEach-Object { $_.six.akamai_fingerprint } | Sort-Object -Unique) -join ' || '
    runs           = $results
}
$summaryPath = Join-Path $OutDir ("$Tag" + '_summary.json')
$summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
"SUMMARY " + ($summary | Select-Object tag, mode, count, ok_200, all_six_match, settings_match, window_match, pseudo_match, fields_match, priority_match, order_match | ConvertTo-Json -Compress)
# 标记行（复跑判定用：一条命令即可看出通过与否；格式固定，见 docs/NET_REGRESS.md 的「如何复跑」）
"H2_SIX=$($summary.all_six_match)/$($summary.count)"
"OK200=$($summary.ok_200)/$($summary.count)"
"MARKER=$($summary.tag) h2_six=$($summary.all_six_match)/$($summary.count) ok200=$($summary.ok_200)/$($summary.count)"
"SUMMARY_FILE=$summaryPath"
