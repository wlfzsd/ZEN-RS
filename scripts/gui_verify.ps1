# theme=zen-plus-rs status=active date=2026-12-09
# GUI 运行时验证：起真实 release 二进制（带真实已下载过滤列表），核对窗口可见/内存/单进程/无 WebView2，
# 截图留证；再用 WM_CLOSE 验证产品语义「隐藏到托盘、进程继续常驻」，最后用 --quit 验证 10s 内优雅退出。
# 用法：pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\gui_verify.ps1 [-Binary <exe>] [-SourceData <已下载列表的 data 目录>]
# 退出码：0=全部通过；1=有用例失败；2=环境不足
$ErrorActionPreference = 'Stop'
# 任何异常都必须收拾干净：GUI 子进程不能留在后台（否则下次双击会撞单实例锁），
# 调用方也要拿到明确的错误码而不是"没输出"。
trap {
    if ($script:proc -and $script:proc.Id) {
        Stop-Process -Id $script:proc.Id -Force -ErrorAction SilentlyContinue
    }
    try { Stop-Transcript | Out-Null } catch { }
    Write-Host ("GUI_VERIFY=ERROR " + $_)
    exit 9
}

$Root = Split-Path -Parent $PSScriptRoot
$Binary = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe')
$SourceData = ''
for ($i = 0; $i -lt $args.Count; $i++) {
    if ($args[$i] -eq '-Binary' -and $i + 1 -lt $args.Count) { $Binary = $args[$i + 1] }
    if ($args[$i] -eq '-SourceData' -and $i + 1 -lt $args.Count) { $SourceData = $args[$i + 1] }
}
if (-not (Test-Path $Binary)) {
    Write-Host "GUI_VERIFY=ENV_MISSING 二进制不存在：$Binary"
    exit 2
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$work = Join-Path 'E:\zen-smoke' ("gui-" + $stamp)
$cfg = Join-Path $work 'cfg'
New-Item -ItemType Directory -Path $cfg -Force | Out-Null
# 先把 Write-Host 输出录进文件：这个脚本会起 GUI 进程并截图，万一卡住，
# 调用方（或下一次排查）能直接看到卡在哪一步，而不是只看得到"没输出"。
$transcript = Join-Path $work 'transcript.txt'
try { Start-Transcript -Path $transcript -Force | Out-Null } catch { }
$data = $SourceData
if (-not $data) { $data = Join-Path $work 'data' }
New-Item -ItemType Directory -Path $data -Force | Out-Null

function Get-Sha256Hex([string]$Text) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash($bytes)
    ($hash | ForEach-Object { $_.ToString('x2') }) -join ''
}

# ---- 1. 配置：只保留"本地已有缓存"的列表，避免联网下载拖慢验证 ----
$defaultCfg = 'E:\zen-smoke\20261209-021543\cfg\config.json'
if (-not (Test-Path $defaultCfg)) {
    Write-Host "GUI_VERIFY=ENV_MISSING 缺少默认配置样本：$defaultCfg"
    exit 2
}
$cfgObj = Get-Content -Raw -Encoding UTF8 $defaultCfg | ConvertFrom-Json
$kept = @()
$dropped = 0
foreach ($list in $cfgObj.filter.filterLists) {
    $key = Get-Sha256Hex $list.url
    $cacheFile = Join-Path (Join-Path $data 'filters') ($key + '.cache.txt')
    if (Test-Path $cacheFile) {
        $kept += $list
    } else {
        $dropped++
    }
}
Write-Host ("CONFIG kept=" + @($kept).Count + " dropped_no_cache=" + $dropped)
if (@($kept).Count -eq 0) {
    Write-Host 'GUI_VERIFY=ENV_MISSING 没有任何列表有本地缓存，无法做真实规则装载验证'
    exit 2
}
$cfgObj.filter.filterLists = $kept
$cfgObj.certmanager.caInstalled = $false
$cfgJson = $cfgObj | ConvertTo-Json -Depth 12
$cfgPath = Join-Path $cfg 'config.json'
[System.IO.File]::WriteAllText($cfgPath, $cfgJson, (New-Object System.Text.UTF8Encoding($false)))

$env:ZEN_PLUS_CONFIG_DIR = $cfg
$env:ZEN_PLUS_DATA_DIR = $data
$outLog = Join-Path $work 'gui.out.log'
$errLog = Join-Path $work 'gui.err.log'

# ---- 2. 起进程 ----
# 记录启动时刻的日志行数：日志文件跨运行追加，直接 grep 会命中**上一次运行**的
# finalize 行（第一版就是这么误判"装载已完成"的，截图里代理还显示"已停止"）。
$logDir = Join-Path $data 'logs'
$logBaseline = 0
foreach ($lf in @(Get-ChildItem $logDir -Filter '*.log' -ErrorAction SilentlyContinue)) {
    $logBaseline += @(Get-Content -Encoding UTF8 $lf.FullName -ErrorAction SilentlyContinue).Count
}
$mainLog = Join-Path $logDir 'zen-plus-rs.log'
$mainBaseline = 0
if (Test-Path $mainLog) { $mainBaseline = @(Get-Content -Encoding UTF8 $mainLog -ErrorAction SilentlyContinue).Count }
Write-Host ("LOGBASELINE main=" + $mainBaseline)

$proc = Start-Process -FilePath $Binary -ArgumentList @('--start') -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog
$script:proc = $proc
Write-Host ("LAUNCH pid=" + $proc.Id + " cfg=" + $cfg + " data=" + $data)

$problems = @()
$windowOk = $false
$handle = [IntPtr]::Zero
$winSig = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public class WinEnum {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder text, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr hWnd, StringBuilder text, int max);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
    public static List<IntPtr> WindowsOf(uint targetPid) {
        List<IntPtr> result = new List<IntPtr>();
        EnumWindows(delegate(IntPtr hWnd, IntPtr lParam) {
            uint pid;
            GetWindowThreadProcessId(hWnd, out pid);
            if (pid == targetPid) { result.Add(hWnd); }
            return true;
        }, IntPtr.Zero);
        return result;
    }
    public static string TitleOf(IntPtr hWnd) {
        StringBuilder sb = new StringBuilder(512);
        GetWindowTextW(hWnd, sb, 512);
        return sb.ToString();
    }
    public static string ClassOf(IntPtr hWnd) {
        StringBuilder sb = new StringBuilder(256);
        GetClassNameW(hWnd, sb, 256);
        return sb.ToString();
    }
}
'@
# 只用默认引用集编译（System / System.Collections.Generic / System.Text /
# System.Runtime.InteropServices）。传 -ReferencedAssemblies 会**替换**默认引用集，
# 导致 `List<>` 解析失败——踩过一次，别再传。
Add-Type -TypeDefinition $winSig

# 主窗口判据：属于本进程、可见、宽高都 > 300、**标题以 "Zen" 开头**。
# 为什么要标题：控制台子系统会先建一个 993x519 的 ConsoleWindowClass 窗口，
# 只按尺寸会被它骗过去（第一版就是这么误判成 PASS 的）。
# 为什么不用 MainWindowHandle：eframe 会先建一个 16x16 隐藏辅助窗口，可能先被它抢到。
function Find-MainWindow([int]$TargetPid) {
    $best = [IntPtr]::Zero
    $bestArea = 0
    foreach ($h in [WinEnum]::WindowsOf([uint32]$TargetPid)) {
        if (-not [WinEnum]::IsWindowVisible($h)) { continue }
        $title = [WinEnum]::TitleOf($h)
        $class = [WinEnum]::ClassOf($h)
        if (-not ($title -like 'Zen*')) { continue }
        if ($class -eq 'ConsoleWindowClass' -or $class -eq 'PseudoConsoleWindow') { continue }
        $rect = New-Object WinEnum+RECT
        if (-not [WinEnum]::GetWindowRect($h, [ref]$rect)) { continue }
        $w = $rect.Right - $rect.Left
        $hgt = $rect.Bottom - $rect.Top
        if ($w -le 300 -or $hgt -le 300) { continue }
        $area = $w * $hgt
        Write-Host ("WINDOWCAND handle=" + $h + " w=" + $w + " h=" + $hgt + " title=" + $title + " class=" + $class)
        if ($area -gt $bestArea) {
            $bestArea = $area
            $best = $h
        }
    }
    return $best
}

# ---- 3. 等待规则装载完成（读日志里的 finalize 行）----
# 顺序很重要：真实列表 320k 条，装载要几秒到几十秒，窗口是在装载之后才建的。
# 所以先等装载、再找窗口，否则只会找到控制台窗口。
$loaded = $false
$deadline = (Get-Date).AddSeconds(180)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    $p = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
    if (-not $p) { break }
    if (Test-Path $mainLog) {
        $fresh = @(Get-Content -Encoding UTF8 $mainLog -ErrorAction SilentlyContinue | Select-Object -Skip $mainBaseline)
        foreach ($line in $fresh) {
            if ($line -match 'filter finalize') { $loaded = $true }
        }
    }
    if ($loaded) { break }
}
Write-Host ("RULELOAD finalize_seen=" + $loaded)
if (-not $loaded) { $problems += 'RULELOAD 180s 内未看到本轮 filter finalize 日志' }

# ---- 4. 找可见主窗口（标题 Zen*）----
$deadline = (Get-Date).AddSeconds(90)
while ((Get-Date) -lt $deadline) {
    $p = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
    if (-not $p) { break }
    $candidate = Find-MainWindow $proc.Id
    if ($candidate -ne [IntPtr]::Zero) {
        $handle = $candidate
        $windowOk = $true
        break
    }
    Start-Sleep -Milliseconds 700
}
if (-not $windowOk) {
    $problems += 'WINDOW 未在 90s 内出现可见主窗口（>300x300）'
} else {
    $rect = New-Object WinEnum+RECT
    [void][WinEnum]::GetWindowRect($handle, [ref]$rect)
    Write-Host ("WINDOW handle=" + $handle + " title=" + [WinEnum]::TitleOf($handle) + " class=" + [WinEnum]::ClassOf($handle) + " w=" + ($rect.Right - $rect.Left) + " h=" + ($rect.Bottom - $rect.Top))
}

# ---- 5. 截图（用窗口矩形，而不是整屏）----
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
# 截图前先把窗口提到前台并等它画完：egui 在未聚焦时按需重绘，抓早了会拍到
# 窗口区域里"上一次留在屏幕上的别的内容"（第一版截图左下角有别的程序的字）。
[void][WinEnum]::SetForegroundWindow($handle)
Start-Sleep -Milliseconds 1500
$shotPath = Join-Path $work 'gui-window.png'
if ($windowOk) {
    $rect = New-Object WinEnum+RECT
    $got = [WinEnum]::GetWindowRect($handle, [ref]$rect)
    $w = $rect.Right - $rect.Left
    $h = $rect.Bottom - $rect.Top
    Write-Host ("WINDOWRECT ok=" + $got + " w=" + $w + " h=" + $h)
    if ($got -and $w -gt 100 -and $h -gt 100) {
        $bmp = New-Object System.Drawing.Bitmap($w, $h)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($rect.Left, $rect.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)))
        $bmp.Save($shotPath, [System.Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose()
        $bmp.Dispose()
        $shotBytes = (Get-Item $shotPath).Length
        Write-Host ("SCREENSHOT path=" + $shotPath + " bytes=" + $shotBytes)
        if ($shotBytes -le 0) { $problems += 'SCREENSHOT 截图为空' }
    } else {
        $problems += 'WINDOWRECT 窗口矩形异常'
    }
}

# ---- 6. 内存 / 单进程 / 无 WebView2 ----
$p = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
if ($p) {
    $wsMb = [math]::Round($p.WS / 1MB, 1)
    Write-Host ("MEMORY ws_mb=" + $wsMb)
    $children = @(Get-CimInstance Win32_Process -Filter ("ParentProcessId=" + $proc.Id) -ErrorAction SilentlyContinue)
    $nonConhost = @($children | Where-Object { $_.Name -ne 'conhost.exe' })
    Write-Host ("CHILDREN total=" + $children.Count + " non_conhost=" + $nonConhost.Count)
    if ($nonConhost.Count -gt 0) { $problems += ('CHILDREN 出现子进程: ' + (($nonConhost | ForEach-Object { $_.Name }) -join ',')) }
    $webview = @($children | Where-Object { $_.Name -like '*webview2*' })
    if ($webview.Count -gt 0) { $problems += 'WEBVIEW 出现 WebView2 子进程' } else { Write-Host 'WEBVIEW none' }
} else {
    $problems += 'PROCESS 中途退出（规则装载阶段）'
}

# ---- 7. WM_CLOSE：产品语义＝隐藏到托盘、进程继续常驻（2026-12-09 行为变更，旧断言已过时）----
# 依据（真源）：
#   - crates/zen-gui/src/app.rs:567-576：有托盘时 CancelClose + hide_to_tray，不退出进程；
#   - crates/zen-gui/src/app.rs:615-627：hide_to_tray 只发 Visible(false)/Minimized(true)；
#   - crates/zen-gui/src/app.rs:509-513：只有托盘创建失败才退回"关窗=直接退出"。
# 所以断言改为：①主窗口变为不可见（同一 hwnd IsWindowVisible=false）②进程仍存活（代理常驻）
# ③托盘图标存在（证据见下）；拿不到托盘证据时按约定降级为「进程存活＋--quit 能优雅退出」。
$aliveAfterClose = $false
$hiddenAfterClose = $false
if ($p -and $windowOk) {
    [void][WinEnum]::PostMessage($handle, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 250
        if (-not (Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)) { break }
        if (-not [WinEnum]::IsWindowVisible($handle)) { $hiddenAfterClose = $true; break }
    }
    $aliveAfterClose = [bool](Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)
    Write-Host ("CLOSE hidden=" + $hiddenAfterClose + " alive=" + $aliveAfterClose)
    if (-not $aliveAfterClose) {
        $problems += 'CLOSE 关窗后进程退出（产品语义应为隐藏到托盘、代理继续常驻）'
    } elseif (-not $hiddenAfterClose) {
        $problems += 'CLOSE 关窗后 20s 内主窗口仍可见（应隐藏到托盘）'
    }
} elseif ($p) {
    $problems += 'CLOSE 没拿到主窗口句柄，无法验证关窗语义'
}

# 托盘图标证据：产品只在 tray-icon 的 Shell_NotifyIconW(NIM_ADD) 成功后才会打「托盘图标已创建」
# （crates/zen-gui/src/app.rs:504-508 的 Ok 分支；tray-icon-0.24.2/src/platform_impl/windows/mod.rs:153,608
#  在 NIM_ADD 返回 FALSE 时直接 Err）。Win11 的托盘是 XAML，跨进程枚举不到按钮，
# 因此这里以本条日志为 Shell_NotifyIcon 成功证据；日志也拿不到时降级为「进程存活＋--quit 优雅退出」。
$trayEvidence = 'none'
if ($aliveAfterClose) {
    $freshLines = @()
    if (Test-Path $mainLog) {
        $freshLines = @(Get-Content -Encoding UTF8 $mainLog -ErrorAction SilentlyContinue | Select-Object -Skip $mainBaseline)
    }
    $trayHit = @($freshLines | Where-Object { $_ -match '托盘图标已创建' } | Select-Object -First 1)
    $hideHit = @($freshLines | Where-Object { $_ -match '窗口已隐藏，代理继续运行' } | Select-Object -First 1)
    if ($trayHit.Count -gt 0) {
        $trayEvidence = 'log'
        Write-Host ("TRAY evidence=log line=" + $trayHit[0].Trim())
    }
    if ($hideHit.Count -gt 0) {
        Write-Host ("CLOSE_HIDE evidence=log line=" + $hideHit[0].Trim())
    }
    if ($trayEvidence -eq 'none') {
        $trayEvidence = 'fallback_quit'
        Write-Host 'TRAY evidence=fallback（进程存活＋--quit 优雅退出，由下面 QUIT 段断言兜住）'
    }
}

# ---- 8. --quit：通知常驻实例退出，进程必须在 10s 内退出（优雅退出）----
$quitDetail = 'not_run'
if ([bool](Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)) {
    $quitOut = Join-Path $work 'quit.out.log'
    $quitErr = Join-Path $work 'quit.err.log'
    $quitProc = Start-Process -FilePath $Binary -ArgumentList @('--quit') -PassThru -Wait `
        -RedirectStandardOutput $quitOut -RedirectStandardError $quitErr
    $quitStdout = ''
    if (Test-Path $quitOut) { $quitStdout = (Get-Content -LiteralPath $quitOut -Raw -Encoding UTF8) }
    $quitDetail = ("req_exit=" + $quitProc.ExitCode + " stdout='" + ("" + $quitStdout).Trim() + "'")
    Write-Host ("QUITREQ " + $quitDetail)
    if ($quitProc.ExitCode -ne 0) {
        $problems += ('QUIT --quit 返回非 0（没有找到运行中的 GUI 实例）：' + $quitProc.ExitCode)
    }
    $quitSw = [System.Diagnostics.Stopwatch]::StartNew()
    $quitExited = $proc.WaitForExit(10000)
    $quitSw.Stop()
    if (-not $quitExited) {
        Write-Host ("QUIT exited=false elapsed_ms=" + $quitSw.ElapsedMilliseconds)
        $problems += 'QUIT --quit 后 10s 内进程未退出'
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    } else {
        $proc.WaitForExit()
        $quitCode = $proc.ExitCode
        Write-Host ("QUIT exited=true code=" + $quitCode + " elapsed_ms=" + $quitSw.ElapsedMilliseconds)
        $quitDetail += (" gui_exit=" + $quitCode + " elapsed_ms=" + $quitSw.ElapsedMilliseconds)
        if ($quitCode -ne 0) { $problems += ('QUIT GUI 进程退出码非 0：' + $quitCode) }
        if (Test-Path $mainLog) {
            $afterQuit = @(Get-Content -Encoding UTF8 $mainLog -ErrorAction SilentlyContinue | Select-Object -Skip $mainBaseline)
            $quitHit = @($afterQuit | Where-Object { $_ -match '收到退出指令' } | Select-Object -First 1)
            if ($quitHit.Count -gt 0) { Write-Host ("QUIT_LOG evidence=log line=" + $quitHit[0].Trim()) }
        }
    }
} else {
    $problems += 'QUIT 进程已不在，无法验证 --quit 优雅退出'
}
Write-Host ("QUIT_SUMMARY " + $quitDetail + " tray_evidence=" + $trayEvidence)

$logBytes = 0
$logFiles = @(Get-ChildItem (Join-Path $data 'logs') -Filter '*.log' -ErrorAction SilentlyContinue)
foreach ($lf in $logFiles) { $logBytes += $lf.Length }
Write-Host ("LOG files=" + $logFiles.Count + " bytes=" + $logBytes)
if ($logBytes -le 0) { $problems += 'LOG 日志为空' }

Write-Host ("WORKDIR " + $work)
if ($problems.Count -eq 0) {
    Write-Host 'GUI_VERIFY=PASS'
    try { Stop-Transcript | Out-Null } catch { }
    exit 0
}
foreach ($problem in $problems) { Write-Host ("  [FAIL] " + $problem) }
Write-Host ("GUI_VERIFY=FAIL count=" + $problems.Count)
try { Stop-Transcript | Out-Null } catch { }
exit 1
