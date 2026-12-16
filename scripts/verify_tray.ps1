# theme=gui-tray status=active date=2026-12-09
# 端到端验证「系统托盘 + 关窗隐藏 + --quit」：
#   1) 临时配置目录起 GUI（--start），等真实窗口出现（EnumWindows，排除控制台窗口）
#   2) 发 WM_CLOSE → 断言进程存活 / 窗口不可见 / 代理端口仍 LISTENING
#   3) curl 走代理访问本地 python 源站拿 200
#   4) 隐藏 10 秒的进程 CPU 增量 < 1 秒（防空转）
#   5) zen-plus-rs.exe --quit → 断言 GUI 退出、退出码 0、端口与进程无残留
# 输出：TRAY=PASS 或 TRAY=FAIL <原因>；退出码 0/1。
# 只杀本脚本记录的 PID（python 源站），不做任何文件删除；临时目录保留供排查。

param(
    [string]$Exe = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe'),
    [int]$HideSeconds = 10
)

$ErrorActionPreference = 'Stop'
$scriptStart = Get-Date
$repoRoot = Split-Path -Parent $PSScriptRoot

Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class TrayProbe {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder buf, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr hWnd, StringBuilder buf, int max);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wparam, IntPtr lparam);
}
"@

function Write-Step([string]$Text) {
    Write-Output "[verify] $Text"
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Wait-Until([scriptblock]$Probe, [int]$TimeoutSec, [string]$What) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $value = & $Probe
        if ($value) {
            return $value
        }
        Start-Sleep -Milliseconds 250
    }
    throw "等待超时（${TimeoutSec}s）：$What"
}

# 列出属于指定进程的所有顶层窗口（含标题/类名/是否可见）
function Get-ProcWindows([uint32]$ProcId) {
    $found = New-Object System.Collections.ArrayList
    $collector = [TrayProbe+EnumWindowsProc] {
        param([IntPtr]$hWnd, [IntPtr]$lParam)
        $owner = [uint32]0
        [void][TrayProbe]::GetWindowThreadProcessId($hWnd, [ref]$owner)
        if ($owner -eq $ProcId) {
            $title = New-Object System.Text.StringBuilder 512
            [void][TrayProbe]::GetWindowTextW($hWnd, $title, 512)
            $cls = New-Object System.Text.StringBuilder 256
            [void][TrayProbe]::GetClassNameW($hWnd, $cls, 256)
            [void]$found.Add([pscustomobject]@{
                Handle  = $hWnd
                Title   = $title.ToString()
                Class   = $cls.ToString()
                Visible = [TrayProbe]::IsWindowVisible($hWnd)
            })
        }
        return $true
    }
    [void][TrayProbe]::EnumWindows($collector, [IntPtr]::Zero)
    return $found
}

function Get-FreePort {
    $listener = New-Object System.Net.Sockets.TcpListener -ArgumentList @([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    return $port
}

function Get-ListenState([int]$Port) {
    if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        $conn = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
        return ($conn.Count -gt 0)
    }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.Connect('127.0.0.1', $Port)
        return $true
    }
    catch {
        return $false
    }
    finally {
        $client.Dispose()
    }
}

function Get-LogHit([string]$LogFile, [string]$Marker) {
    if (-not (Test-Path -LiteralPath $LogFile)) {
        return $null
    }
    return (Get-Content -LiteralPath $LogFile -Encoding UTF8 | Where-Object { $_.Contains($Marker) } | Select-Object -First 1)
}

$envConfigBefore = $env:ZEN_PLUS_CONFIG_DIR
$envDataBefore = $env:ZEN_PLUS_DATA_DIR
$noProxyBefore = $env:no_proxy
$NOProxyBefore = $env:NO_PROXY

$guiProc = $null
$pythonProc = $null
$tempRoot = $null
$pass = $false
$reason = ''

try {
    Assert-True (Test-Path -LiteralPath $Exe) "发布版不存在：$Exe（先跑 build.ps1 build --release）"
    $python = Get-Command python -ErrorAction SilentlyContinue
    Assert-True ($null -ne $python) '找不到 python（需要 python -m http.server 起本地源站）'

    # 1) 临时环境：配置目录（空过滤列表，不联网）+ 数据目录（日志）+ 源站目录
    $tempRoot = Join-Path $env:TEMP ("zen-tray-verify-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $cfgDir = Join-Path $tempRoot 'config'
    $dataDir = Join-Path $tempRoot 'data'
    $serveDir = Join-Path $tempRoot 'www'
    New-Item -ItemType Directory -Force -Path $cfgDir, $dataDir, $serveDir | Out-Null

    $defaultCfgPath = Join-Path $repoRoot 'crates\zen-core\src\default-config.json'
    Assert-True (Test-Path -LiteralPath $defaultCfgPath) "找不到默认配置：$defaultCfgPath"
    $cfg = Get-Content -Raw -Encoding UTF8 -LiteralPath $defaultCfgPath | ConvertFrom-Json
    $cfg.filter.filterLists = @()
    $cfgJson = $cfg | ConvertTo-Json -Depth 20
    [System.IO.File]::WriteAllText((Join-Path $cfgDir 'config.json'), $cfgJson, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $serveDir 'index.html'), "<html><body>zen tray verify</body></html>", (New-Object System.Text.UTF8Encoding($false)))

    # 2) 本地 python 源站
    $httpPort = Get-FreePort
    $pythonProc = Start-Process -FilePath $python.Source -PassThru -WindowStyle Hidden `
        -ArgumentList @('-m', 'http.server', "$httpPort", '--bind', '127.0.0.1', '--directory', $serveDir) `
        -RedirectStandardOutput (Join-Path $tempRoot 'python.out.log') `
        -RedirectStandardError (Join-Path $tempRoot 'python.err.log')
    [void](Wait-Until { Get-ListenState $httpPort } 20 "本地 python 源站监听 $httpPort")
    Write-Step "本地源站：python PID=$($pythonProc.Id)，http://127.0.0.1:$httpPort/index.html"

    # 3) 起 GUI（--start 立即启动代理；端口固定，便于脚本断言）
    $proxyPort = Get-FreePort
    $guiOut = Join-Path $tempRoot 'gui.out.log'
    $guiErr = Join-Path $tempRoot 'gui.err.log'
    $env:ZEN_PLUS_CONFIG_DIR = $cfgDir
    $env:ZEN_PLUS_DATA_DIR = $dataDir
    $guiProc = Start-Process -FilePath $Exe -PassThru `
        -ArgumentList @('--start', '--port', "$proxyPort") `
        -RedirectStandardOutput $guiOut -RedirectStandardError $guiErr
    Write-Step "GUI 启动：PID=$($guiProc.Id)，代理端口=$proxyPort，配置目录=$cfgDir"

    $guiWin = Wait-Until {
        $wins = Get-ProcWindows ([uint32]$guiProc.Id)
        # 2026-12-12 修订：提交 1cf59a2（2026-12-11 04:36「1:1 Go v3.2.3 布局对齐」）把主窗口标题从
        # "Zen <版本>" 改为 "Zen"（crates/zen-gui/src/main.rs:780 .with_title("Zen")），
        # 原断言 ^Zen\s+\d+\.\d+ 永远不匹配 → 60s 超时并误报 TRAY=FAIL。
        # 现接受无版本标题，仍要求标题以 Zen 开头且排除 ConsoleWindowClass。
        $hit = @($wins | Where-Object { $_.Visible -and $_.Class -ne 'ConsoleWindowClass' -and $_.Title -match '^Zen(\s+\d+\.\d+)?$' })
        if ($hit.Count -gt 0) { return $hit[0] }
        return $null
    } 60 'GUI 窗口出现（标题匹配 Zen <version>，排除 ConsoleWindowClass）'
    Write-Step "GUI 窗口：hwnd=$($guiWin.Handle) 标题='$($guiWin.Title)' 类名='$($guiWin.Class)'"

    [void](Wait-Until { Get-ListenState $proxyPort } 25 "代理端口 $proxyPort 进入 LISTENING")
    Write-Step "代理已监听 127.0.0.1:$proxyPort"

    # 4) 发 WM_CLOSE → 期望：窗口藏起来，进程与代理继续
    [void][TrayProbe]::PostMessageW($guiWin.Handle, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
    Write-Step "已向 hwnd=$($guiWin.Handle) 发送 WM_CLOSE"

    $hiddenWin = Wait-Until {
        $wins = Get-ProcWindows ([uint32]$guiProc.Id)
        $hit = @($wins | Where-Object { $_.Handle -eq $guiWin.Handle -and -not $_.Visible })
        if ($hit.Count -gt 0) { return $hit[0] }
        return $null
    } 20 '关窗后窗口隐藏（同一 hwnd IsWindowVisible=false）'

    $guiProc.Refresh()
    Assert-True (-not $guiProc.HasExited) "关窗后 GUI 进程不应退出（PID=$($guiProc.Id)）"
    Assert-True (Get-ListenState $proxyPort) "关窗后代理端口 $proxyPort 应仍 LISTENING"
    Write-Step "关窗后：进程存活 PID=$($guiProc.Id)，窗口 Visible=$($hiddenWin.Visible)，端口 $proxyPort 仍 LISTENING"

    $logFile = Join-Path $dataDir 'logs\zen-plus-rs.log'
    $hitTray = Get-LogHit $logFile '托盘图标已创建'
    Assert-True ($null -ne $hitTray) "日志缺少可核验文案：托盘图标已创建（$logFile）"
    Write-Step "日志命中：$($hitTray.Trim())"
    $hitHide = Get-LogHit $logFile '窗口已隐藏，代理继续运行'
    Assert-True ($null -ne $hitHide) "日志缺少可核验文案：窗口已隐藏，代理继续运行"
    Write-Step "日志命中：$($hitHide.Trim())"

    # 5) 隐藏状态下走代理拿 200（清掉 no_proxy，--noproxy= 显式强制走代理）
    $env:no_proxy = $null
    $env:NO_PROXY = $null
    $httpCode = (& curl.exe -s -S --max-time 20 -o NUL -w '%{http_code}' -x "http://127.0.0.1:$proxyPort" '--noproxy=' "http://127.0.0.1:$httpPort/index.html")
    Write-Step "curl 走代理 http_code=$httpCode"
    Assert-True ("$httpCode".Trim() -eq '200') "走代理访问本地源站应返回 200，实际 '$httpCode'"

    # 6) 隐藏期 CPU 增量（防空转）
    $cpuBefore = (Get-Process -Id $guiProc.Id).TotalProcessorTime.TotalSeconds
    Start-Sleep -Seconds $HideSeconds
    $cpuAfter = (Get-Process -Id $guiProc.Id).TotalProcessorTime.TotalSeconds
    $cpuDelta = [math]::Round($cpuAfter - $cpuBefore, 3)
    Write-Step ("隐藏 {0} 秒 CPU 增量：{1} 秒（阈值 < 1 秒）" -f $HideSeconds, $cpuDelta)
    Assert-True ($cpuDelta -lt 1.0) "隐藏期间 CPU 增量 $cpuDelta 秒 ≥ 1 秒（存在空转）"

    # 7) --quit：通知已运行实例退出，自身退出码 0
    $quitOut = Join-Path $tempRoot 'quit.out.log'
    $quitErr = Join-Path $tempRoot 'quit.err.log'
    $quitProc = Start-Process -FilePath $Exe -PassThru -Wait `
        -ArgumentList @('--quit') `
        -RedirectStandardOutput $quitOut -RedirectStandardError $quitErr
    $quitStdout = (Get-Content -LiteralPath $quitOut -Raw -Encoding UTF8)
    Write-Step "--quit 退出码=$($quitProc.ExitCode)，stdout='$($quitStdout.Trim())'"
    Assert-True ($quitProc.ExitCode -eq 0) "--quit 应返回 0（存在运行中实例），实际 $($quitProc.ExitCode)"

    Assert-True ($guiProc.WaitForExit(25000)) '--quit 后 GUI 进程 25 秒内未退出'
    $guiCode = $guiProc.ExitCode
    Write-Step "GUI 进程已退出，退出码=$guiCode"
    Assert-True ($guiCode -eq 0) "GUI 退出码应为 0，实际 $guiCode"

    Start-Sleep -Milliseconds 500
    Assert-True ($null -eq (Get-Process -Id $guiProc.Id -ErrorAction SilentlyContinue)) "进程 $($guiProc.Id) 仍存在（有残留）"
    Assert-True (-not (Get-ListenState $proxyPort)) "退出后代理端口 $proxyPort 仍在监听（有残留）"
    Write-Step "退出后无残留：进程已消失、端口 $proxyPort 已关闭"

    $hitQuit = Get-LogHit $logFile '收到退出指令'
    Assert-True ($null -ne $hitQuit) "日志缺少可核验文案：收到退出指令"
    Write-Step "日志命中：$($hitQuit.Trim())"

    $pass = $true
}
catch {
    $reason = $_.Exception.Message
}
finally {
    if ($null -ne $pythonProc -and -not $pythonProc.HasExited) {
        # 只杀本脚本记录的 PID，并核对进程名与启动时间（机器上有大量用户在跑的 python）
        $proc = Get-Process -Id $pythonProc.Id -ErrorAction SilentlyContinue
        if ($null -ne $proc -and $proc.ProcessName -like 'python*' -and $proc.StartTime -ge $scriptStart) {
            Stop-Process -Id $pythonProc.Id -Force -ErrorAction SilentlyContinue
            Write-Step "已结束本地源站 python PID=$($pythonProc.Id)"
        }
    }
    if ($null -ne $guiProc) {
        $gui = Get-Process -Id $guiProc.Id -ErrorAction SilentlyContinue
        if ($null -ne $gui) {
            Write-Step "[清理] 强制结束残留 GUI PID=$($guiProc.Id)"
            Stop-Process -Id $guiProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    $env:ZEN_PLUS_CONFIG_DIR = $envConfigBefore
    $env:ZEN_PLUS_DATA_DIR = $envDataBefore
    $env:no_proxy = $noProxyBefore
    $env:NO_PROXY = $NOProxyBefore
    if ($null -ne $tempRoot) {
        Write-Step "临时目录（保留供排查）：$tempRoot"
    }
}

if ($pass) {
    Write-Output 'TRAY=PASS'
    exit 0
}
Write-Output "TRAY=FAIL $reason"
exit 1
