# theme=ui-parity status=active date=2026-12-11
# 向原版 Zen.exe 的 WebView2 子窗口投递滚轮消息（mouse_event 滚轮实测无效，PostMessage WM_MOUSEWHEEL 有效）。
# 用法：pwsh -File scripts\zen_orig_wheel.ps1 -Notches -6      # 负数向下，正数向上；1 notch=120
param(
    [int]$Notches = -6,
    [int]$ClientX = 225,
    [int]$ClientY = 335
)
$ErrorActionPreference = 'Stop'
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class M3 {
  [DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(POINT p);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
}
"@
[void][M3]::SetProcessDPIAware()
$proc = Get-Process Zen -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1
if (-not $proc) { throw '原版 Zen.exe 未运行' }
$wr = New-Object M3+RECT; [void][M3]::GetWindowRect($proc.MainWindowHandle, [ref]$wr)
$p = New-Object M3+POINT
$p.X = $wr.Left + $ClientX
$p.Y = $wr.Top + $ClientY
$child = [M3]::WindowFromPoint($p)
$delta = [int]($Notches * 120)
$wParam = [IntPtr]((($delta -band 0xFFFF) -shl 16))
$lParam = [IntPtr](($p.Y -shl 16) -bor $p.X)
for ($i = 0; $i -lt [Math]::Abs($Notches); $i++) {
    [void][M3]::PostMessage($child, 0x020A, $wParam, $lParam)
    Start-Sleep -Milliseconds 120
}
"WHEEL_NOTCHES=$Notches CHILD=$child AT=$($p.X),$($p.Y)"