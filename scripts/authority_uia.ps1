# theme=ui-parity status=active date=2026-12-11
# 对 Go 原版 Zen.exe（WebView2）用 UI Automation 枚举/点击/滚动。
# 为什么需要：①mouse_event 合成点击在 WebView2 上实测无效；②滚轮同样无效（00/05 两次
# 截图 hash 一致），但 UIA 暴露 DOM 且支持 ScrollPattern，不依赖前台焦点。
# 用法：
#   pwsh -File scripts\authority_uia.ps1 -Action dump [-Filter 正则]
#   pwsh -File scripts\authority_uia.ps1 -Action click -Name "过滤列表"
#   pwsh -File scripts\authority_uia.ps1 -Action scroll [-Times 3]      # 向下大段滚
#   pwsh -File scripts\authority_uia.ps1 -Action point -Name "启动"
param(
    [string]$Action = 'dump',
    [string]$Name = '',
    [string]$Filter = '',
    [int]$Times = 3,
    [string]$Out = '测试临时\ui-authority-20261211\uia-dump.txt'
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W2 {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, int dx, int dy, uint d, int e);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
}
"@
[void][W2]::SetProcessDPIAware()

$proc = Get-Process Zen -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1
if (-not $proc) { throw '原版 Zen.exe 未运行' }
$root = [System.Windows.Automation.AutomationElement]::FromHandle($proc.MainWindowHandle)
$AE = [System.Windows.Automation.AutomationElement]
$TS = [System.Windows.Automation.TreeScope]

if ($Action -eq 'scroll') {
    $scroller = $null
    $all = $root.FindAll($TS::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    foreach ($e in $all) {
        $sp = $null
        if ($e.TryGetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern, [ref]$sp)) { $scroller = $sp; $hit = $e.Current.Name; break }
    }
    if (-not $scroller) { throw '未找到支持 ScrollPattern 的元素' }
    for ($i = 0; $i -lt $Times; $i++) {
        $scroller.Scroll([System.Windows.Automation.ScrollAmount]::NoAmount, [System.Windows.Automation.ScrollAmount]::LargeIncrement)
        Start-Sleep -Milliseconds 350
    }
    $v = $scroller.Current.VerticalScrollPercent
    "SCROLLED_ON=$hit VERTICAL_PERCENT=$v TIMES=$Times"
    return
}

$all = $root.FindAll($TS::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
$rows = New-Object System.Collections.ArrayList
foreach ($e in $all) {
    try { $n = $e.Current.Name } catch { continue }
    if ([string]::IsNullOrWhiteSpace($n)) { continue }
    $t = $e.Current.ControlType.ProgrammaticName -replace 'ControlType\.', ''
    $r = $e.Current.BoundingRectangle
    [void]$rows.Add(('{0} | {1} | {2},{3},{4},{5}' -f $t, $n, [int]$r.X, [int]$r.Y, [int]$r.Width, [int]$r.Height))
}
$file = Join-Path (Get-Location) $Out
New-Item -ItemType Directory -Force (Split-Path $file -Parent) | Out-Null
Set-Content -Path $file -Value $rows -Encoding UTF8
"UIA_TOTAL=" + $rows.Count + " -> " + $file

if ($Action -eq 'dump') {
    $sel = $rows
    if ($Filter) { $sel = $rows | Where-Object { $_ -match $Filter } }
    $sel | Select-Object -First 80
    return
}

$targets = $rows | Where-Object { ($_.Split(' | ')[1]) -eq $Name }
if ($targets.Count -eq 0) { $targets = $rows | Where-Object { ($_.Split(' | ')[1]) -like "*$Name*" } }
if ($targets.Count -eq 0) { throw "UIA 未找到元素: $Name" }
$target = @($targets)[0]
"TARGET=$target"
$parts = $target.Split(' | ')[2].Split(',')
$x = [int]$parts[0] + [int]([int]$parts[2] / 2)
$y = [int]$parts[1] + [int]([int]$parts[3] / 2)
if ($Action -eq 'point') { "POINT=$x,$y"; return }
[void][W2]::SetCursorPos($x, $y)
Start-Sleep -Milliseconds 150
[W2]::mouse_event(0x0002, 0, 0, 0, 0)
Start-Sleep -Milliseconds 60
[W2]::mouse_event(0x0004, 0, 0, 0, 0)
Start-Sleep -Milliseconds 800
"CLICKED_AT=$x,$y"