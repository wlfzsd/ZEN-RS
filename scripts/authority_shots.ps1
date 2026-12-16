# theme=ui-parity status=active date=2026-12-11
# 原版 Zen.exe 截图助手：挪窗→置顶→(可选滚轮)→(可选点击)→屏幕拷贝→取消置顶。
# 用法：pwsh -File scripts\authority_shots.ps1 -Name x [-Wheel -600] [-Click x,y]
param(
    [string]$Out = '测试临时\ui-authority-20261211',
    [string]$Name = '',
    # 目标进程名：默认原版 Go 客户端 'Zen'；我们的 Rust 客户端用 'zen-plus-rs'。
    [string]$ProcessName = 'Zen',
    [int[]]$Click = @(),
    [int]$Wheel = 0,
    [string]$Action = 'capture',
    [int[]]$Move = @(60, 60),
    [int]$WaitMs = 700
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref POINT p);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, int dx, int dy, uint d, int e);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
}
"@
[void][W]::SetProcessDPIAware()
$proc = Get-Process $ProcessName -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1
if (-not $proc) { throw "进程 $ProcessName 未运行（无主窗口）" }
$hwnd = $proc.MainWindowHandle
[void][W]::ShowWindow($hwnd, 9)
$wr = New-Object W+RECT; [void][W]::GetWindowRect($hwnd, [ref]$wr)
$ww = $wr.Right - $wr.Left; $wh = $wr.Bottom - $wr.Top
if ($Action -eq 'info') { "HWND=$hwnd WINDOW=$($wr.Left),$($wr.Top),$($wr.Right),$($wr.Bottom)"; return }
[void][W]::SetWindowPos($hwnd, [IntPtr](-1), $Move[0], $Move[1], $ww, $wh, 0x10)
[void][W]::SetForegroundWindow($hwnd)
Start-Sleep -Milliseconds 350
[void][W]::GetWindowRect($hwnd, [ref]$wr)
$cx = $wr.Left + [int]($ww / 2); $cy = $wr.Top + [int]($wh / 2)
if ($Wheel -ne 0) {
    [void][W]::SetCursorPos($cx, $cy)
    Start-Sleep -Milliseconds 120
    $delta = [int]$Wheel; if ($delta -lt 0) { $delta = $delta + 65536 }; [W]::mouse_event(0x0800, 0, 0, [uint32]$delta, 0)
    Start-Sleep -Milliseconds 500
}
if ($Click.Count -ge 2) {
    $p = New-Object W+POINT; $p.X = $Click[0]; $p.Y = $Click[1]
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    [void][W]::SetCursorPos($p.X, $p.Y)
    Start-Sleep -Milliseconds 150
    [W]::mouse_event(0x0002, 0, 0, 0, 0); Start-Sleep -Milliseconds 60; [W]::mouse_event(0x0004, 0, 0, 0, 0)
    Start-Sleep -Milliseconds $WaitMs
}
$w = $wr.Right - $wr.Left; $h = $wr.Bottom - $wr.Top
$dir = Join-Path (Get-Location) $Out
New-Item -ItemType Directory -Force $dir | Out-Null
if ([string]::IsNullOrWhiteSpace($Name)) { $Name = 'shot-' + (Get-Date -Format 'HHmmss') }
$file = Join-Path $dir ($Name + '.png')
$bmp = New-Object System.Drawing.Bitmap $w, $h
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($wr.Left, $wr.Top, 0, 0, (New-Object System.Drawing.Size($w, $h)))
$bmp.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
[void][W]::SetWindowPos($hwnd, [IntPtr](-2), $wr.Left, $wr.Top, $w, $h, 0x10)
$g.Dispose(); $bmp.Dispose()
"SHOT=$file SIZE=${w}x${h} AT=$($wr.Left),$($wr.Top)"
