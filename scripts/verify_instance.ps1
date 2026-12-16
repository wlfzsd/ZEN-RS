# theme=zen-tray status=active date=2026-12-09
# 单实例锁 / 唤醒已运行窗口 / --quit 退出 验收脚本（真实进程，端到端）
#
# 判据（任一不满足即 INSTANCE=FAIL）：
#   1. 第一个 GUI 起来后，第二个 GUI（普通启动）退出码 0，且提示"已有一个 Zen 实例在运行"
#   2. 第一个 GUI 在托盘隐藏后，被第二个 GUI 唤醒 → 窗口重新可见
#   3. 全程只有第一个 GUI 进程存活（单实例锁生效）
#   4. --quit 让第一个 GUI 正常退出（退出码 0），之后 --quit 无实例 → 退出码非 0
#
# 注意：只按本脚本记录的 PID 结束进程；不碰机器上其它 zen-plus-rs/python 进程。

param(
    [string]$Exe = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe'),
    [int]$ReadySeconds = 45
)

$ErrorActionPreference = 'Stop'
$script:ownPids = @()

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class InstProbe {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder text, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr hWnd, StringBuilder text, int max);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
}
"@

function Fail([string]$why) {
    Write-Output "INSTANCE=FAIL $why"
    exit 1
}

function Get-ProcWindows([int]$Wanted) {
    $found = New-Object System.Collections.ArrayList
    $cb = [InstProbe+EnumWindowsProc]{
        param($hwnd, $lparam)
        $procId = [uint32]0
        [void][InstProbe]::GetWindowThreadProcessId($hwnd, [ref]$procId)
        if ($procId -eq $Wanted) {
            $cls = New-Object System.Text.StringBuilder 256
            [void][InstProbe]::GetClassNameW($hwnd, $cls, 256)
            $title = New-Object System.Text.StringBuilder 512
            [void][InstProbe]::GetWindowTextW($hwnd, $title, 512)
            if ($cls.ToString() -ne 'ConsoleWindowClass') {
                [void]$found.Add([pscustomobject]@{
                    Hwnd = $hwnd
                    Title = $title.ToString()
                    Class = $cls.ToString()
                    Visible = [InstProbe]::IsWindowVisible($hwnd)
                })
            }
        }
        return $true
    }
    [void][InstProbe]::EnumWindows($cb, [IntPtr]::Zero)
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
    $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    return ($null -ne $conn)
}

function Wait-LogLine([string]$Path, [string]$Needle, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $Path) {
            $hit = Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction SilentlyContinue |
                Where-Object { $_ -like "*$Needle*" } | Select-Object -First 1
            if ($hit) { return $hit }
        }
        Start-Sleep -Milliseconds 300
    }
    return $null
}

# 读重定向文件为文本（空文件在 PS 5.1 下 -Raw 返回 $null，必须兜住，否则 .Trim() 会崩）。
function Read-Text([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $text = Get-Content -Raw -Encoding UTF8 -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($null -eq $text) { return '' }
    return $text.Trim()
}

$tmpRoot = Join-Path $env:TEMP ('zen-instance-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$cfgDir = Join-Path $tmpRoot 'config'
$dataDir = Join-Path $tmpRoot 'data'
$outDir = Join-Path $tmpRoot 'out'
New-Item -ItemType Directory -Force -Path $cfgDir, $dataDir, $outDir | Out-Null

if (-not (Test-Path -LiteralPath $Exe)) { Fail "找不到可执行文件：$Exe" }

# 临时配置：filterLists 置空，避免联网下载规则（与 verify_tray.ps1 同口径）。
$defaultCfg = Join-Path $PSScriptRoot '..\crates\zen-core\src\default-config.json'
$cfgObject = Get-Content -Raw -Encoding UTF8 -LiteralPath $defaultCfg | ConvertFrom-Json
$cfgObject.filter.filterLists = @()
$cfgPath = Join-Path $cfgDir 'config.json'
[System.IO.File]::WriteAllText($cfgPath, ($cfgObject | ConvertTo-Json -Depth 20), (New-Object System.Text.UTF8Encoding($false)))

$env:ZEN_PLUS_CONFIG_DIR = $cfgDir
$env:ZEN_PLUS_DATA_DIR = $dataDir
$logPath = Join-Path $dataDir 'logs\zen-plus-rs.log'
$port = Get-FreePort

Write-Output "[instance] 临时目录：$tmpRoot；代理端口：$port"

try {
    # ---------- 1. 第一个 GUI ----------
    $guiOut = Join-Path $outDir 'gui1.out'
    $guiErr = Join-Path $outDir 'gui1.err'
    $gui1 = Start-Process -FilePath $Exe -ArgumentList @('--start', '--port', "$port") -PassThru `
        -RedirectStandardOutput $guiOut -RedirectStandardError $guiErr
    $script:ownPids += $gui1.Id
    Write-Output "[instance] GUI1 PID=$($gui1.Id)"

    $ready = Wait-LogLine $logPath '托盘图标已创建' $ReadySeconds
    if (-not $ready) { Fail "GUI1 未在 ${ReadySeconds}s 内创建托盘（日志：$logPath）" }
    Write-Output "[instance] 日志命中：$ready"

    $window = $null
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        $candidate = Get-ProcWindows $gui1.Id | Where-Object { $_.Title -like 'Zen*' } | Select-Object -First 1
        if ($candidate) { $window = $candidate; break }
        Start-Sleep -Milliseconds 300
    }
    if (-not $window) { Fail "GUI1 没有找到标题为 Zen* 的窗口" }
    Write-Output "[instance] GUI1 窗口：hwnd=$($window.Hwnd) 标题='$($window.Title)' 类名='$($window.Class)'"
    Start-Sleep -Seconds 1
    if (-not (Get-ListenState $port)) { Fail "代理端口 $port 未处于 LISTENING" }
    Write-Output "[instance] 代理端口 $port 监听中"

    # ---------- 2. 隐藏到托盘 ----------
    [void][InstProbe]::PostMessageW($window.Hwnd, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
    $hidden = $false
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        $now = Get-ProcWindows $gui1.Id | Where-Object { $_.Hwnd -eq $window.Hwnd } | Select-Object -First 1
        if ($now -and -not $now.Visible) { $hidden = $true; break }
        Start-Sleep -Milliseconds 300
    }
    if (-not $hidden) { Fail "发送 WM_CLOSE 后窗口没有隐藏" }
    Write-Output "[instance] 已发送 WM_CLOSE：窗口 Visible=False，进程存活=$((Get-Process -Id $gui1.Id -ErrorAction SilentlyContinue) -ne $null)"

    # ---------- 3. 第二个 GUI（普通启动）→ 应唤醒 GUI1 后退出 ----------
    $dupOut = Join-Path $outDir 'dup.out'
    $dupErr = Join-Path $outDir 'dup.err'
    $dup = Start-Process -FilePath $Exe -PassThru -RedirectStandardOutput $dupOut -RedirectStandardError $dupErr
    $script:ownPids += $dup.Id
    $dupExited = $dup.WaitForExit(30000)
    if (-not $dupExited) {
        Stop-Process -Id $dup.Id -Force -ErrorAction SilentlyContinue
        Fail "第二个 GUI 30 秒内没有退出（单实例锁未生效）"
    }
    $dupText = Read-Text $dupOut
    $dupErrText = Read-Text $dupErr
    Write-Output "[instance] 第二个 GUI 退出码=$($dup.ExitCode) stdout='$dupText' stderr='$dupErrText'"
    if ($dup.ExitCode -ne 0) { Fail "第二个 GUI 退出码是 $($dup.ExitCode)，应为 0" }
    if ($dupText -notlike '*已有一个 Zen 实例在运行*') { Fail "第二个 GUI 没有输出重复启动提示：$dupText" }

    # 等 GUI1 被唤醒（隐藏时每秒轮询一次逻辑帧）
    $awake = $false
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        $now = Get-ProcWindows $gui1.Id | Where-Object { $_.Hwnd -eq $window.Hwnd } | Select-Object -First 1
        if ($now -and $now.Visible) { $awake = $true; break }
        Start-Sleep -Milliseconds 300
    }
    if (-not $awake) { Fail "第二个 GUI 已通知，但 GUI1 窗口没有被唤回" }
    $wakeLine = Wait-LogLine $logPath '收到另一个实例的唤醒请求' 10
    if (-not $wakeLine) { Fail "日志缺少唤醒记录（路径 $logPath）" }
    Write-Output "[instance] 日志命中：$wakeLine"

    $alive = @(Get-Process -Id $gui1.Id -ErrorAction SilentlyContinue)
    if ($alive.Count -ne 1) { Fail "GUI1 意外退出（单实例锁路径不应影响第一实例）" }
    Write-Output "[instance] 单实例生效：只剩 GUI1 PID=$($gui1.Id)，窗口已恢复可见"

    # ---------- 4. --quit 退出第一个 GUI ----------
    $quitOut = Join-Path $outDir 'quit.out'
    $quitErr = Join-Path $outDir 'quit.err'
    $quit = Start-Process -FilePath $Exe -ArgumentList @('--quit') -PassThru -Wait `
        -RedirectStandardOutput $quitOut -RedirectStandardError $quitErr
    $quitText = Read-Text $quitOut
    Write-Output "[instance] --quit 退出码=$($quit.ExitCode)，stdout='$quitText'"
    if ($quit.ExitCode -ne 0) { Fail "--quit 退出码是 $($quit.ExitCode)，应为 0" }

    $gui1Exited = $gui1.WaitForExit(25000)
    if (-not $gui1Exited) {
        Stop-Process -Id $gui1.Id -Force -ErrorAction SilentlyContinue
        Fail "GUI1 收到 --quit 后 25 秒内没有退出"
    }
    Write-Output "[instance] GUI1 已退出，退出码=$($gui1.ExitCode)"
    if ($gui1.ExitCode -ne 0) { Fail "GUI1 退出码是 $($gui1.ExitCode)，应为 0" }
    $quitLine = Wait-LogLine $logPath '收到退出指令' 5
    if ($quitLine) { Write-Output "[instance] 日志命中：$quitLine" }

    # ---------- 5. 没有实例时 --quit：幂等 exit 0 + 打印 not running ----------
    # 契约变更（2026-12-12 lead 裁决）：旧口径"无实例必须非 0"改为幂等 0——已经把要停的东西
    # 停掉了就算成功，脚本收尾连调两次不会第二次报错。见 docs\QUIT_CHANNEL_FIX.md §5。
    $emptyOut = Join-Path $outDir 'empty.out'
    $emptyErr = Join-Path $outDir 'empty.err'
    $empty = Start-Process -FilePath $Exe -ArgumentList @('--quit') -PassThru -Wait `
        -RedirectStandardOutput $emptyOut -RedirectStandardError $emptyErr
    $emptyText = Read-Text $emptyOut
    $emptyErrText = Read-Text $emptyErr
    Write-Output "[instance] 空实例 --quit 退出码=$($empty.ExitCode)，stdout='$emptyText' stderr='$emptyErrText'"
    if ($empty.ExitCode -ne 0) { Fail "没有实例时 --quit 应返回 0（幂等），实际 $($empty.ExitCode)" }
    if ($emptyText -notlike '*not running*') { Fail "没有实例时 --quit 应打印 not running，实际 stdout='$emptyText'" }
    if ($emptyText -like '*已停止运行中的 Zen 实例*') { Fail "没有实例时 --quit 不应谎报已停止，实际 stdout='$emptyText'" }

    # 连调第二次（幂等）：同一脚本收尾重复调用不得报错。
    $empty2Out = Join-Path $outDir 'empty2.out'
    $empty2Err = Join-Path $outDir 'empty2.err'
    $empty2 = Start-Process -FilePath $Exe -ArgumentList @('--quit') -PassThru -Wait `
        -RedirectStandardOutput $empty2Out -RedirectStandardError $empty2Err
    $empty2Text = Read-Text $empty2Out
    Write-Output "[instance] 空实例 --quit 第二次（幂等）退出码=$($empty2.ExitCode)，stdout='$empty2Text'"
    if ($empty2.ExitCode -ne 0) { Fail "第二次空实例 --quit 应仍返回 0（幂等），实际 $($empty2.ExitCode)" }
    if ($empty2Text -notlike '*not running*') { Fail "第二次空实例 --quit 应打印 not running，实际 stdout='$empty2Text'" }

    $residue = @(Get-Process -Id $gui1.Id -ErrorAction SilentlyContinue)
    if ($residue.Count -ne 0) { Fail "GUI1 进程残留（单实例锁/事件未释放）" }
    if (Get-ListenState $port) { Fail "代理端口 $port 关闭后仍在监听" }

    Write-Output "INSTANCE=PASS"
    exit 0
}
finally {
    foreach ($procId in $script:ownPids) {
        $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if ($proc) { Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue }
    }
    $env:ZEN_PLUS_CONFIG_DIR = $null
    $env:ZEN_PLUS_DATA_DIR = $null
}
