# theme=zen-plus-rs status=active date=2026-12-09
# 端到端冒烟测试：真实起 zen-plus-rs 进程 + python 源站 + curl 经代理
#   A 阶段：空配置目录首次启动 → 应生成默认 config.json（拿到即杀，避免下载 56 个过滤列表）
#   B 阶段：改写为最小配置（filterLists=[] + 6 条测试规则）
#   C 阶段：二次启动 → 逐类规则验证（拦截/例外/按类型/改写/响应头）+ 单进程/内存/日志/退出
#   D 阶段：按应用分流（proxy.routing.apps）：curl.exe=block → 403；换成不匹配的进程名 → 200（反证）
# 用法：pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\smoke.ps1 [-Binary <exe>]
# 退出码：0=全部用例通过；1=有用例失败；2=环境不足
$ErrorActionPreference = 'Stop'
$LF = [string][char]10

$Root = Split-Path -Parent $PSScriptRoot
$Binary = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe')
for ($i = 0; $i -lt $args.Count; $i++) {
    if ($args[$i] -eq '-Binary' -and $i + 1 -lt $args.Count) { $Binary = $args[$i + 1] }
}
if (-not (Test-Path $Binary)) {
    $alt = Join-Path $Root 'target\release\zen-plus-rs.exe'
    if (Test-Path $alt) { $Binary = $alt }
}

$problems = @()
if (-not (Test-Path $Binary)) { $problems += "二进制不存在：$Binary" }
if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) { $problems += 'curl.exe 不可用' }
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { $problems += 'python 不可用' }
if ($problems.Count -gt 0) {
    Write-Host ('SMOKE=ENV_MISSING ' + ($problems -join '; '))
    exit 2
}

function Say([string]$Text) { Write-Host $Text }

function Get-FreePort {
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $l.Start()
    $p = $l.LocalEndpoint.Port
    $l.Stop()
    return $p
}

function Wait-ListeningPort([int]$Port, [int]$TimeoutMs) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $c = $null
        try {
            $c = [System.Net.Sockets.TcpClient]::new()
            $c.Connect('127.0.0.1', $Port)
            if ($c.Connected) { return $true }
        } catch { }
        finally { if ($c) { $c.Dispose() } }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

function Invoke-Curl([string[]]$CurlArgs) {
    $out = & curl.exe @CurlArgs 2>&1
    return [pscustomobject]@{ Exit = $LASTEXITCODE; Text = ($out -join $LF) }
}

function Start-ZenProxy([string]$LogPath) {
    $p = Start-Process -FilePath $Binary -ArgumentList @('--headless', '--port', '0') -PassThru -WindowStyle Hidden -RedirectStandardOutput $LogPath -RedirectStandardError ($LogPath + '.err')
    $line = $null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt 40000) {
        if (Test-Path $LogPath) {
            $line = (Get-Content -Path $LogPath -ErrorAction SilentlyContinue | Where-Object { $_ -match 'listening on 127\.0\.0\.1:(\d+)' } | Select-Object -First 1)
            if ($line) { break }
        }
        if ($p.HasExited) { break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $line) {
        $errText = ''
        if (Test-Path ($LogPath + '.err')) { $errText = Get-Content -Raw -Path ($LogPath + '.err') }
        if (-not $p.HasExited) { try { Stop-Process -Id $p.Id -Force } catch { } }
        throw "代理未打印监听端口。exited=$($p.HasExited) stderr=$errText"
    }
    $m = [regex]::Match($line, 'listening on 127\.0\.0\.1:(\d+)')
    return [pscustomobject]@{ Proc = $p; Port = [int]$m.Groups[1].Value; Line = $line }
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Work = "E:\zen-smoke\$stamp"
$Origin = Join-Path $Work 'origin'
$CfgDir = Join-Path $Work 'cfg'
$DataDir = Join-Path $Work 'data'
New-Item -ItemType Directory -Force -Path $Origin, $CfgDir, $DataDir | Out-Null
$env:ZEN_PLUS_CONFIG_DIR = $CfgDir
$env:ZEN_PLUS_DATA_DIR = $DataDir
Say "工作目录 $Work"

Set-Content -Path (Join-Path $Origin 'index.html') -Value '<!doctype html><html><head><title>origin</title></head><body><p>hello zen</p></body></html>' -Encoding UTF8
Set-Content -Path (Join-Path $Origin 'page.html') -Value '<html><body>plain page</body></html>' -Encoding UTF8
Set-Content -Path (Join-Path $Origin 'ads.js') -Value 'console.log("ad script");' -Encoding UTF8
Set-Content -Path (Join-Path $Origin 'allowed.js') -Value 'console.log("allowed");' -Encoding UTF8

$OriginPort = Get-FreePort
$FirstLog = Join-Path $Work 'first.out.log'
$ProxyLog = Join-Path $Work 'proxy.out.log'
$OriginLog = Join-Path $Work 'origin.out.log'
$originProc = $null
$proxyProc = $null
$ProxyPort = 0
$results = New-Object System.Collections.Generic.List[object]

function Add-Result([string]$Name, [string]$Expect, [string]$Actual, [bool]$Ok, [string]$Detail) {
    $results.Add([pscustomobject][ordered]@{ Case = $Name; Expect = $Expect; Actual = $Actual; Ok = $Ok; Detail = $Detail })
    $mark = if ($Ok) { 'PASS' } else { 'FAIL' }
    Say ("  [{0}] {1} | 期望 {2} | 实际 {3} {4}" -f $mark, $Name, $Expect, $Actual, $Detail)
}

# 读本次运行 data\logs 下的日志文本：按应用分流的启动自报走 zen_core 日志写入端，
# 不进 stdout 重定向文件（stdout 只有 "listening on ..." 一行）。
function Get-DataLogText() {
    $ld = Join-Path $DataDir 'logs'
    if (-not (Test-Path $ld)) { return '' }
    $files = @(Get-ChildItem -Path $ld -Filter '*.log' -Recurse -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) { return '' }
    return (($files | ForEach-Object { Get-Content -Raw -Path $_.FullName -ErrorAction SilentlyContinue }) -join $LF)
}

try {
    # ---- A 阶段：空目录首次启动应生成 config.json ----
    # 注意：首启动会按默认配置去下载 56 个过滤列表（耗时且依赖网络），
    # 因此这里只等 config.json 落盘就立刻杀掉，不等 listening。
    Say ''
    Say '=== A 阶段：首次启动生成配置 ==='
    $cfgPath = Join-Path $CfgDir 'config.json'
    $first = Start-Process -FilePath $Binary -ArgumentList @('--headless', '--port', '0') -PassThru -WindowStyle Hidden -RedirectStandardOutput $FirstLog -RedirectStandardError ($FirstLog + '.err')
    $swA = [System.Diagnostics.Stopwatch]::StartNew()
    while ($swA.ElapsedMilliseconds -lt 20000 -and -not (Test-Path $cfgPath)) {
        if ($first.HasExited) { break }
        Start-Sleep -Milliseconds 150
    }
    $cfgOk = Test-Path $cfgPath
    $cfgLen = 0
    if ($cfgOk) { $cfgLen = (Get-Item $cfgPath).Length }
    Add-Result 'A01 首次启动生成 config.json' 'cfg\config.json 存在且非空' "exists=$cfgOk bytes=$cfgLen waited_ms=$($swA.ElapsedMilliseconds)" ($cfgOk -and $cfgLen -gt 1000) ''
    if (-not $first.HasExited) { Stop-Process -Id $first.Id -Force }
    Start-Sleep -Milliseconds 700

    # ---- B 阶段：写最小配置（空列表 + 6 条规则） ----
    Say ''
    Say '=== B 阶段：写入最小配置与测试规则 ==='
    $cfg = Get-Content -Raw -Path $cfgPath -Encoding UTF8 | ConvertFrom-Json
    # 首启配置按 Go 版 `default-config.json` 原样落盘，只含 filterLists；myRules/rules/
    # proxy.upstream 由 serde 默认值在解析时补齐，落盘前需显式补属性（PSObject 不能直接赋值新属性）。
    function Ensure-Prop($obj, [string]$name, $value) {
        if ($null -eq $obj.PSObject.Properties[$name]) {
            $obj | Add-Member -NotePropertyName $name -NotePropertyValue $value
        }
    }
    Ensure-Prop $cfg.filter 'myRules' @()
    Ensure-Prop $cfg.filter 'rules' @()
    Ensure-Prop $cfg.proxy 'upstream' ([pscustomobject][ordered]@{ enabled = $false; type = 'http'; host = ''; port = 0; username = ''; password = '' })
    $cfg.filter.filterLists = @()
    $cfg.filter.myRules = @()
    $cfg.filter.rules = @(
        '||blocked.invalid^',
        '||navblock.invalid^$document',
        '||127.0.0.1^$script',
        '@@||127.0.0.1/allowed.js^$script',
        '||127.0.0.1^$removeparam=utm_source',
        '||127.0.0.1^$removeheader=server',
        '||127.0.0.1^$csp=default-src none'
    )
    $cfg.proxy.port = 0
    $cfg.proxy.upstream.enabled = $false
    $cfg | ConvertTo-Json -Depth 10 | Set-Content -Path $cfgPath -Encoding UTF8
    Say ("  规则条数 = " + $cfg.filter.rules.Count)

    # ---- 源站 ----
    $originProc = Start-Process -FilePath 'python' -ArgumentList @('-m', 'http.server', "$OriginPort", '--bind', '127.0.0.1', '--directory', $Origin) -PassThru -WindowStyle Hidden -RedirectStandardOutput $OriginLog -RedirectStandardError ($OriginLog + '.err')
    if (-not (Wait-ListeningPort $OriginPort 15000)) { throw "源站未监听 $OriginPort" }
    Say "  源站就绪 127.0.0.1:$OriginPort"

    # ---- C 阶段：带规则启动 ----
    Say ''
    Say '=== C 阶段：带规则启动并逐类验证 ==='
    $second = Start-ZenProxy $ProxyLog
    $proxyProc = $second.Proc
    $ProxyPort = $second.Port
    Say "  代理就绪 127.0.0.1:$ProxyPort (pid=$($proxyProc.Id))"

    $px = "http://127.0.0.1:$ProxyPort"
    $originBase = "http://127.0.0.1:$OriginPort"

    $r = Invoke-Curl @('-s', '-o', 'NUL', '-w', '%{http_code}', '--proxy', $px, "$originBase/page.html")
    Add-Result 'C01 HTTP 直通' '200' $r.Text.Trim() ($r.Exit -eq 0 -and $r.Text.Trim() -eq '200') "curl_exit=$($r.Exit)"

    $r = Invoke-Curl @('-s', '-o', 'NUL', '-w', '%{http_code}', '--proxy', $px, 'http://blocked.invalid/ad.js')
    # 子资源被拦 → 204 空体（zen-filter/src/engine.rs:633：只有文档导航才回拦截页）
    Add-Result 'C02 域锚定拦截（子资源）' '204' $r.Text.Trim() ($r.Text.Trim() -eq '204') "curl_exit=$($r.Exit)"

    # 文档导航被拦 → 403 拦截页（判定要求 Sec-Fetch-Dest/Mode/User 三件套，与浏览器一致；
    # 见 crates/zen-filter/src/engine.rs:635 is_user_navigation）
    $docHeaders = @('-H', 'Sec-Fetch-Dest: document', '-H', 'Sec-Fetch-Mode: navigate', '-H', 'Sec-Fetch-User: ?1', '-H', 'Sec-Fetch-Site: none')
    # 顶层导航只有带 `$document` 的规则才拦（Go networkrules/rule/rule.go:157-160 语义）
    $r = Invoke-Curl (@('-s', '-o', 'NUL', '-w', '%{http_code}', '--proxy', $px) + $docHeaders + @('http://navblock.invalid/'))
    Add-Result 'C02b 域锚定拦截（文档导航）' '403' $r.Text.Trim() ($r.Text.Trim() -eq '403') "curl_exit=$($r.Exit)"

    $r = Invoke-Curl @('-s', '-o', 'NUL', '-w', '%{http_code}', '-H', 'Sec-Fetch-Dest: script', '--proxy', $px, "$originBase/ads.js")
    Add-Result 'C03 $script 按请求类型拦截' '204' $r.Text.Trim() ($r.Text.Trim() -eq '204') "curl_exit=$($r.Exit)"

    $r = Invoke-Curl @('-s', '-o', 'NUL', '-w', '%{http_code}', '-H', 'Sec-Fetch-Dest: document', '--proxy', $px, "$originBase/ads.js")
    Add-Result 'C04 同 URL 文档类型放行' '200' $r.Text.Trim() ($r.Text.Trim() -eq '200') "curl_exit=$($r.Exit)"

    $r = Invoke-Curl @('-s', '-o', 'NUL', '-w', '%{http_code}', '-H', 'Sec-Fetch-Dest: script', '--proxy', $px, "$originBase/allowed.js")
    Add-Result 'C05 @@ 例外放行（同类型同域）' '200' $r.Text.Trim() ($r.Text.Trim() -eq '200') "curl_exit=$($r.Exit)"

    $r = Invoke-Curl @('-s', '-o', 'NUL', '-D', '-', '--proxy', $px, "$originBase/page.html?utm_source=x&a=1")
    $code = ([regex]::Match($r.Text, '(?im)^HTTP/[\d.]+ (\d{3})')).Groups[1].Value
    $loc = ([regex]::Match($r.Text, '(?im)^location:\s*(.+)$')).Groups[1].Value.Trim()
    Add-Result 'C06 $removeparam 改写' '3xx + Location 无 utm_source 有 a=1' "code=$code loc=$loc" ($code -match '^3\d\d$' -and $loc -notmatch 'utm_source' -and $loc -match 'a=1') ''

    $r = Invoke-Curl @('-s', '-o', 'NUL', '-D', '-', '--proxy', $px, "$originBase/page.html")
    $hasServer = ($r.Text -match '(?im)^server:')
    Add-Result 'C07 $removeheader=server 生效' '响应无 Server 头' "has_server=$hasServer" (-not $hasServer) ''

    $hasCsp = ($r.Text -match '(?im)^content-security-policy:')
    Add-Result 'C08 $csp 追加响应头' '响应含 content-security-policy' "has_csp=$hasCsp" $hasCsp ''

    $r = Invoke-Curl @('-k', '-s', '-o', 'NUL', '-w', '%{http_code}', '--proxy', $px, 'https://blocked.invalid/')
    Add-Result 'C09 HTTPS MITM 拦截（子资源）' '204' $r.Text.Trim() ($r.Text.Trim() -eq '204') "curl_exit=$($r.Exit)"

    $r = Invoke-Curl (@('-k', '-s', '-o', 'NUL', '-w', '%{http_code}', '--proxy', $px) + $docHeaders + @('https://navblock.invalid/'))
    Add-Result 'C09b HTTPS MITM 拦截（文档导航）' '403' $r.Text.Trim() ($r.Text.Trim() -eq '403') "curl_exit=$($r.Exit)"

    $r = Invoke-Curl @('-k', '-s', '-o', 'NUL', '-w', '%{http_code}', '--max-time', '25', '--proxy', $px, 'https://example.com/')
    Add-Result 'C10 HTTPS MITM 直通真实站点' '200' $r.Text.Trim() ($r.Text.Trim() -eq '200') "curl_exit=$($r.Exit)"

    # 2026-12-12：只统计「被测二进制路径」的实例。原来按映像名数，机器上别的代理遗留的
    # E:\zen-accept\yt\bin\zen-plus-rs.exe --headless 也被计入 → zen=2 误报 C11 失败。
    # 按可执行文件绝对路径过滤，口径仍是"本次被测进程只有 1 个、无 WebView2 子进程"。
    $mine = @(Get-Process -Name 'zen-plus-rs' -ErrorAction SilentlyContinue | Where-Object {
            try { $_.Path -eq $Binary } catch { $false }
        })
    # 只统计"我们自己的子进程"：系统里其它应用的 msedgewebview2 与本产品无关；
    # conhost.exe 是控制台宿主（Start-Process 附带），不算产品进程。
    $children = @()
    if ($mine.Count -ge 1) {
        $children = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($mine[0].Id)" -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notin @('conhost.exe') })
    }
    $wvChild = @($children | Where-Object { $_.Name -match 'msedge' })
    Add-Result 'C11 单进程且无 WebView2 子进程' 'zen-plus-rs=1, 子进程(除 conhost)=0' "zen=$($mine.Count), children=$($children.Count) [$((($children | ForEach-Object { $_.Name }) -join ','))], msedge=$($wvChild.Count)" ($mine.Count -eq 1 -and $children.Count -eq 0 -and $wvChild.Count -eq 0) ''

    $ws = 0
    if ($mine.Count -ge 1) { $ws = [math]::Round($mine[0].WorkingSet64 / 1MB, 1) }
    Add-Result 'C12 headless 内存' '< 150MB' "$ws MB" ($ws -gt 0 -and $ws -lt 150) ''

    $logDir = Join-Path $DataDir 'logs'
    $logs = @()
    if (Test-Path $logDir) { $logs = @(Get-ChildItem -Path $logDir -Filter '*.log' -Recurse -ErrorAction SilentlyContinue) }
    $logText = ($logs | ForEach-Object { Get-Content -Raw -Path $_.FullName -ErrorAction SilentlyContinue }) -join $LF
    Add-Result 'C13 日志落盘非空' '>=1 文件且非空' "files=$($logs.Count), bytes=$($logText.Length)" ($logs.Count -ge 1 -and $logText.Length -gt 0) ''

    Stop-Process -Id $proxyProc.Id -Force
    Start-Sleep -Milliseconds 900
    $left = @(Get-Process -Id $proxyProc.Id -ErrorAction SilentlyContinue)
    Add-Result 'C14 停止后无残留' '0' "$($left.Count)" ($left.Count -eq 0) ''

    # 杀后重启：验证单实例锁被正确释放（不残留锁文件/命名对象）
    $third = Start-ZenProxy (Join-Path $Work 'third.out.log')
    Add-Result 'C15 强制退出后可再次启动' 'listening' $third.Line $true "pid=$($third.Proc.Id)"
    Stop-Process -Id $third.Proc.Id -Force

    # ---- D 阶段：按应用分流（routing.apps） ----
    # 为什么放在 C 之后单独跑：routing.apps 只在代理启动时读取（见 App::new），
    # 且 D01 的规则会把 curl.exe 整体拒绝，混进 C 阶段会让所有用例 403。
    Say ''
    Say '=== D 阶段：按应用分流（routing.apps） ==='
    Start-Sleep -Milliseconds 500

    # D01：curl.exe=block → 经代理的请求必须 403，且启动日志要自报生效规则与来源。
    $cfgD = Get-Content -Raw -Path $cfgPath -Encoding UTF8 | ConvertFrom-Json
    Ensure-Prop $cfgD.proxy 'routing' ([pscustomobject]@{ mode = 'blocklist'; appPaths = @() })
    Ensure-Prop $cfgD.proxy.routing 'apps' @()
    $cfgD.proxy.routing.apps = @([pscustomobject]@{ process = 'curl.exe'; mode = 'block' })
    $cfgD | ConvertTo-Json -Depth 10 | Set-Content -Path $cfgPath -Encoding UTF8
    $d1Log = Join-Path $Work 'd1.out.log'
    $d1 = Start-ZenProxy $d1Log
    $pxD1 = "http://127.0.0.1:$($d1.Port)"
    $r = Invoke-Curl @('-s', '-o', 'NUL', '-w', '%{http_code}', '--proxy', $pxD1, "$originBase/page.html")
    Add-Result 'D01 routing.apps=block 拒绝该进程' '403' $r.Text.Trim() ($r.Text.Trim() -eq '403') "curl_exit=$($r.Exit)"
    # 自报行写在 data\logs（zen_core 日志端），不在 stdout 重定向文件里。
    $d1Text = Get-DataLogText
    # 只匹配 ASCII 片段：日志是 UTF-8 无 BOM，PS 5.1 默认按 ANSI 解码，中文会花，ASCII 不受影响。
    $logHasSource = ($d1Text -match 'proxy\.routing\.apps')
    $logHasRule = ($d1Text -match 'curl\.exe=block')
    Add-Result 'D01b 启动日志自报生效规则与来源' '日志含 proxy.routing.apps 与 curl.exe=block' "source=$logHasSource rule=$logHasRule" ($logHasSource -and $logHasRule) ''
    Stop-Process -Id $d1.Proc.Id -Force
    Start-Sleep -Milliseconds 900

    # D02（反证）：同一份配置只把进程名换成不存在的 → 本机 curl.exe 不命中 → 200。
    # 若 D02 也 403，说明 403 不是"按进程匹配"造成的，D01 结论作废。
    $cfgD.proxy.routing.apps = @([pscustomobject]@{ process = 'definitely-not-curl.exe'; mode = 'block' })
    $cfgD | ConvertTo-Json -Depth 10 | Set-Content -Path $cfgPath -Encoding UTF8
    $d2 = Start-ZenProxy (Join-Path $Work 'd2.out.log')
    $pxD2 = "http://127.0.0.1:$($d2.Port)"
    $r = Invoke-Curl @('-s', '-o', 'NUL', '-w', '%{http_code}', '--proxy', $pxD2, "$originBase/page.html")
    Add-Result 'D02 反证：规则不匹配该进程时放行' '200' $r.Text.Trim() ($r.Text.Trim() -eq '200') "curl_exit=$($r.Exit)"
    # 日志落盘是异步的（应用侧缓冲），刚发完请求立即读会偶发读空（2026-12-13 实测 1/5 次 has_rule=False）。
    # 这里改成有界轮询：最多等 3 s，超时仍未出现即判失败——放宽的是等待时间，不是判据。
    $d2HasRule = $false
    $d2Polls = 0
    for ($i = 0; $i -lt 15; $i++) {
        $d2Polls = $i + 1
        if ((Get-DataLogText) -match 'definitely-not-curl\.exe=block') { $d2HasRule = $true; break }
        Start-Sleep -Milliseconds 200
    }
    Add-Result 'D02b 反证：日志自报的是不匹配规则' '日志含 definitely-not-curl.exe=block（≤3s 内）' "has_rule=$d2HasRule polls=$d2Polls" $d2HasRule ''
    Stop-Process -Id $d2.Proc.Id -Force
    Start-Sleep -Milliseconds 900

    # D03：apps 清空 → 行为回到默认（200），证明新字段缺席/为空不改变既有路径。
    $cfgD.proxy.routing.apps = @()
    $cfgD | ConvertTo-Json -Depth 10 | Set-Content -Path $cfgPath -Encoding UTF8
    $d3 = Start-ZenProxy (Join-Path $Work 'd3.out.log')
    $pxD3 = "http://127.0.0.1:$($d3.Port)"
    $r = Invoke-Curl @('-s', '-o', 'NUL', '-w', '%{http_code}', '--proxy', $pxD3, "$originBase/page.html")
    Add-Result 'D03 apps 为空时行为不变' '200' $r.Text.Trim() ($r.Text.Trim() -eq '200') "curl_exit=$($r.Exit)"
    Stop-Process -Id $d3.Proc.Id -Force
    Start-Sleep -Milliseconds 900
}
catch {
    Add-Result 'EXCEPTION' '无异常' ($_.Exception.Message -replace "[\r\n]+", ' | ') $false ''
}
finally {
    if ($proxyProc -and -not $proxyProc.HasExited) { try { Stop-Process -Id $proxyProc.Id -Force } catch { } }
    if ($originProc -and -not $originProc.HasExited) { try { Stop-Process -Id $originProc.Id -Force } catch { } }
    Remove-Item Env:\ZEN_PLUS_CONFIG_DIR -ErrorAction SilentlyContinue
    Remove-Item Env:\ZEN_PLUS_DATA_DIR -ErrorAction SilentlyContinue
}

Say ''
Say '=== 汇总 ==='
$failed = @($results | Where-Object { -not $_.Ok })
Say ("用例 " + $results.Count + " 项，失败 " + $failed.Count + " 项；工作目录 " + $Work)
if ($failed.Count -eq 0) {
    Say ("SMOKE=PASS cases=" + $results.Count)
    exit 0
}
else {
    Say ("SMOKE=FAIL failed=" + $failed.Count + "/" + $results.Count + " -> " + (($failed | ForEach-Object { $_.Case }) -join ', '))
    exit 1
}
