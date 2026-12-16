# theme=rust-port status=active date=2026-12-09
# 页签「功能性」验证（tabs_verify.ps1 只验渲染，本脚本验真的能操作）：
#   1) 五个页签逐个点击 + 截图 + 亮度/差异判定（沿用 TABS 的像素判据）
#   2) 规则页签：在编辑器里真打字 → 点「保存并重载」→ 断言 cfg\rules.txt 落盘内容包含该行
#   3) 设置页签：点「登录时自动启动 Zen」开关 → 断言 HKCU\...\Run\Zen 出现且命令带 --start --hidden
#                → 再点一次 → 断言注册表值消失（基线原样恢复）
#   4) 日志页签：断言内容非空（亮像素下限）
#
# 用法：
#   pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\tab_funcs.ps1
#   pwsh ... -File scripts\tab_funcs.ps1 -Binary <仓库>\target\release\zen-plus-rs.exe
# 输出：TABFUNC=PASS|FAIL <原因>；退出码 0/1/2（2=环境问题）。
# 约束：只操作临时数据目录（ZEN_PLUS_*），不改用户真实配置；结束时杀自己起的 PID。
#
# 2026-12-09 改造说明（为什么"按钮行/复选框"不能用固定像素阈值）：
#   原先按固定亮度定位（页背景≈27、编辑器底边框≈223、按钮填充≈50、未勾选灰块≈60）。
#   zen-gui 加了明/暗两套主题（crates/zen-gui/src/theme.rs）后，同一控件在浅色主题下
#   亮度完全不同（页背景≈244、按钮≈236、灰块≈236），固定阈值立刻失效（实测报
#   rules-button-row-not-found / settings-autostart-checkbox-not-found）。
#   现在一律先量"当前页面背景亮度"，再按"比背景亮一档（深色主题）/暗一档（浅色主题）"
#   找控件；复选框还要求色块从 x<=12 的页边距开始，排除带缩进的按钮（x≈14）。
#   断言一条没放松：仍要求点击后注册表/文件真的变化。以后改配色请保持这套相对判据，
#   不要再把某个主题的绝对像素值写死。

param(
    [string]$Binary = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe'),
    [string]$Out = '',
    [int]$Port = 17981,
    [int]$ReadySeconds = 60
)

$ErrorActionPreference = 'Stop'

function Write-Step([string]$msg) { Write-Host "[tabfunc] $msg" }

if (-not (Test-Path $Binary)) { Write-Output "TABFUNC=ENV_MISSING 二进制不存在：$Binary"; exit 2 }
if ([string]::IsNullOrWhiteSpace($Out)) { $Out = Join-Path $env:TEMP ('zen-tabfunc-' + (Get-Date -Format 'HHmmss')) }
New-Item -ItemType Directory -Force $Out | Out-Null
$cfgDir = Join-Path $Out 'cfg'
$dataDir = Join-Path $Out 'data'
New-Item -ItemType Directory -Force $cfgDir | Out-Null
New-Item -ItemType Directory -Force $dataDir | Out-Null
# 2026-12-11：过滤页按类型分组（下拉默认「通用」= FilterListType::General，见
# crates/zen-gui/src/ui/filters.rs 的 `type_filter` / `all_types()`），种子列表类型必须给 "general"，
# 否则行被类型过滤隐藏、开关无从定位（原 "ads" 只在「广告」分组可见）。
$config = '{"filter":{"filterLists":[{"name":"TabFunc Test List","type":"general","url":"http://127.0.0.1:9/tabfunc-list.txt","enabled":true,"trusted":false,"locales":[]}],"myRules":[],"rules":[],"assetPort":0},"certmanager":{"caInstalled":false},"proxy":{"port":' + $Port + ',"ignoredHosts":[],"pacPort":0,"routing":{"mode":"blocklist","appPaths":[]},"upstream":{"enabled":false,"type":null,"host":"","port":0,"username":"","password":""}},"updatePolicy":"automatic","locale":""}'
# UTF-8 无 BOM（BOM 会让 JSON 解析失败）
[System.IO.File]::WriteAllText((Join-Path $cfgDir 'config.json'), $config, (New-Object System.Text.UTF8Encoding($false)))

$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunValue = 'Zen'

# ---------- Win32 / 像素 helper ----------
$winSig = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public class W {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder t, int m);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr hWnd, StringBuilder t, int m);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT r);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hWnd, out RECT r);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr hWnd, ref POINT p);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(POINT p);
    [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr h, uint flags);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT p);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);
    [DllImport("user32.dll")] public static extern uint SendInput(uint n, INPUT[] i, int cb);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr hWnd, uint msg, IntPtr wp, IntPtr lp);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] public struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)] public struct KEYBDINPUT { public ushort wVk, wScan; public uint dwFlags, time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Explicit, Size = 40)]
    public struct INPUT { [FieldOffset(0)] public uint type; [FieldOffset(8)] public MOUSEINPUT mi; [FieldOffset(8)] public KEYBDINPUT ki; }

    public static List<IntPtr> WindowsOf(uint targetPid) {
        List<IntPtr> res = new List<IntPtr>();
        EnumWindows(delegate(IntPtr h, IntPtr l) { uint p; GetWindowThreadProcessId(h, out p); if (p == targetPid) res.Add(h); return true; }, IntPtr.Zero);
        return res;
    }
    public static string TitleOf(IntPtr h) { StringBuilder sb = new StringBuilder(512); GetWindowTextW(h, sb, 512); return sb.ToString(); }
    public static string ClassOf(IntPtr h) { StringBuilder sb = new StringBuilder(256); GetClassNameW(h, sb, 256); return sb.ToString(); }
    public static int[] Cursor() { POINT p; GetCursorPos(out p); return new int[] { p.X, p.Y }; }
    // 屏幕点 (x,y) 处的顶层窗口（GA_ROOT=2）：用来判断点击点是否真的落在 GUI 上。
    public static IntPtr RootAt(int x, int y) {
        POINT p; p.X = x; p.Y = y;
        IntPtr h = WindowFromPoint(p);
        return h == IntPtr.Zero ? h : GetAncestor(h, 2);
    }
    public static uint PidOf(IntPtr h) { uint p; GetWindowThreadProcessId(h, out p); return p; }

    public static bool RealClick(int sx, int sy) {
        SetCursorPos(sx, sy);
        System.Threading.Thread.Sleep(90);
        INPUT down = new INPUT(); down.type = 0; down.mi.dwFlags = 0x0002;
        INPUT up = new INPUT(); up.type = 0; up.mi.dwFlags = 0x0004;
        bool a = SendInput(1, new INPUT[] { down }, Marshal.SizeOf(typeof(INPUT))) == 1;
        System.Threading.Thread.Sleep(70);
        bool b = SendInput(1, new INPUT[] { up }, Marshal.SizeOf(typeof(INPUT))) == 1;
        return a && b;
    }
    public static void KeyCombo(ushort vk, bool down) {
        INPUT i = new INPUT(); i.type = 1; i.ki.wVk = vk; i.ki.dwFlags = down ? (uint)0 : 0x0002;
        SendInput(1, new INPUT[] { i }, Marshal.SizeOf(typeof(INPUT)));
        System.Threading.Thread.Sleep(30);
    }
    public static void TypeText(string text) {
        foreach (char c in text) {
            INPUT d = new INPUT(); d.type = 1; d.ki.wScan = c; d.ki.dwFlags = 0x0004; // KEYEVENTF_UNICODE
            SendInput(1, new INPUT[] { d }, Marshal.SizeOf(typeof(INPUT)));
            INPUT u = new INPUT(); u.type = 1; u.ki.wScan = c; u.ki.dwFlags = 0x0004 | 0x0002;
            SendInput(1, new INPUT[] { u }, Marshal.SizeOf(typeof(INPUT)));
            System.Threading.Thread.Sleep(18);
        }
    }
    public static void Wheel(int delta) {
        INPUT i = new INPUT(); i.type = 0; i.mi.dwFlags = 0x0800; i.mi.mouseData = unchecked((uint)delta);
        SendInput(1, new INPUT[] { i }, Marshal.SizeOf(typeof(INPUT)));
        System.Threading.Thread.Sleep(60);
    }
}
'@
Add-Type -TypeDefinition $winSig -ErrorAction Stop

Add-Type -AssemblyName System.Drawing
# 截图只截客户区（与 450x670 标定截图一致）；窗口先被强制调到 450x670 客户区。
function Get-ClientShot([IntPtr]$hwnd, [string]$path) {
    $cr = New-Object W+RECT
    [void][W]::GetClientRect($hwnd, [ref]$cr)
    $w = $cr.Right - $cr.Left
    $h = $cr.Bottom - $cr.Top
    $pt = New-Object W+POINT
    $pt.X = 0; $pt.Y = 0
    [void][W]::ClientToScreen($hwnd, [ref]$pt)
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($pt.X, $pt.Y, 0, 0, (New-Object System.Drawing.Size($w, $h)))
    $g.Dispose()
    $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    return @{ Path = $path; W = $w; H = $h }
}

function Get-Shot([IntPtr]$hwnd, [string]$path) {
    return (Get-ClientShot $hwnd $path).Path
}

# WCAG 相对亮度（sRGB → 线性）：与 theme_shots.ps1 同一算法，供页签自动定位判断"墨迹"用。
function Get-RelLum([int]$r, [int]$g, [int]$b) {
    $f = {
        param([int]$v)
        $s = $v / 255.0
        if ($s -le 0.04045) { return $s / 12.92 }
        return [Math]::Pow((($s + 0.055) / 1.055), 2.4)
    }
    return 0.2126 * (& $f $r) + 0.7152 * (& $f $g) + 0.0722 * (& $f $b)
}

# 亮度统计：返回内容区（跳过顶部标题 34px 与底部页签条 60px）的"亮像素"数量
function Get-Bright([string]$path) {
    $bmp = New-Object System.Drawing.Bitmap($path)
    $count = 0
    $y0 = [int]($bmp.Height * 0.12)
    $y1 = [int]($bmp.Height * 0.88)
    for ($y = $y0; $y -lt $y1; $y += 2) {
        for ($x = 4; $x -lt ($bmp.Width - 4); $x += 2) {
            $c = $bmp.GetPixel($x, $y)
            if (($c.R + $c.G + $c.B) -gt 150) { $count++ }
        }
    }
    $bmp.Dispose()
    return $count
}

# 规则页按钮行自动定位（2026-12-09 起不再写死 y；同日改造为"相对背景"判定）：
# 页面布局会随上方控件增减而整体平移；本函数先量页面背景亮度，再找"一整行里大比例为
# 按钮填充色"的横带（深色主题按钮比背景亮一档、浅色主题比背景暗一档），取第一条高度
# 8~40px 的横带中心。不再依赖固定像素值，换主题（zen-plus-rs theme.rs 的明/暗两套调色板）后仍可用。
function Find-RulesButtonRowY([string]$path) {
    $bmp = New-Object System.Drawing.Bitmap($path)
    try {
        $w = $bmp.Width
        $h = $bmp.Height
        # 1) 页面背景亮度：中线 y=100..140 的样本取中位数（文字像素是少数，中位数抗干扰）。
        $samples = New-Object System.Collections.ArrayList
        for ($y = 100; $y -le 140; $y += 2) {
            $c = $bmp.GetPixel([int]($w / 2), $y)
            [void]$samples.Add(($c.R + $c.G + $c.B) / 3)
        }
        $sorted = @($samples | Sort-Object)
        $bgL = [double]$sorted[[int]($sorted.Count / 2)]
        # 2) 按钮填充带：深色主题＝背景 +8..+32；浅色主题＝背景 -32..-8。
        $lim = [Math]::Min(470, $h - 120)
        foreach ($dir in @(1, -1)) {
            $lo = if ($dir -gt 0) { $bgL + 8 } else { $bgL - 32 }
            $hi = if ($dir -gt 0) { $bgL + 32 } else { $bgL - 8 }
            $runTop = -1
            $runBottom = -1
            for ($y = 150; $y -lt $lim; $y++) {
                $hit = 0
                $tot = 0
                for ($x = 8; $x -lt ($w - 10); $x += 2) {
                    $c = $bmp.GetPixel($x, $y)
                    $l = ($c.R + $c.G + $c.B) / 3
                    if (($l -ge $lo) -and ($l -le $hi)) { $hit++ }
                    $tot++
                }
                if (($tot -gt 0) -and (($hit / $tot) -ge 0.18)) {
                    if ($runTop -lt 0) { $runTop = $y }
                    $runBottom = $y
                }
                elseif ($runTop -ge 0) {
                    $height = $runBottom - $runTop + 1
                    if (($height -ge 8) -and ($height -le 40)) { return ($runTop + [int]($height / 2)) }
                    $runTop = -1
                    $runBottom = -1
                }
            }
            if ($runTop -ge 0) {
                $height = $runBottom - $runTop + 1
                if (($height -ge 8) -and ($height -le 40)) { return ($runTop + [int]($height / 2)) }
            }
        }

        # 2026-12-09 冻结验收实测（暗色，release 6f0b4c86，截图 tab-1-rules.png）：
        # 主题对齐 Go 原版后，按钮填充色 (48,55,64) 与页面底 (47,52,60) 只差 2~3 个亮度单位，
        # 上面的"亮度带"启发式已无法区分（实测返回 -1）；按钮行实测 302..319（第二行 326..343）。
        # 兜底改按"蓝灰填充"色相判：b-r>=15 且 g-r>=6 且 60<=b<=95，行覆盖率>=15%，取首条 8..40px 横带中心。
        # 依据：2026-12-09 17:12 本轮冻结验收截图（同一 450x670 布局）；移除条件：主题若再改按钮色，
        # 先按新截图重标色相带，再删掉此兜底或把它并入上面的通用判定。
        $runTop = -1
        $runBottom = -1
        for ($y = 150; $y -lt [Math]::Min(470, $h - 120); $y++) {
            $hit = 0
            $tot = 0
            for ($x = 8; $x -lt ($w - 10); $x += 2) {
                $c = $bmp.GetPixel($x, $y)
                if ((($c.B - $c.R) -ge 15) -and (($c.G - $c.R) -ge 6) -and ($c.B -ge 60) -and ($c.B -le 95)) { $hit++ }
                $tot++
            }
            if (($tot -gt 0) -and (($hit / $tot) -ge 0.15)) {
                if ($runTop -lt 0) { $runTop = $y }
                $runBottom = $y
            }
            elseif ($runTop -ge 0) {
                $height = $runBottom - $runTop + 1
                if (($height -ge 8) -and ($height -le 40)) { return ($runTop + [int]($height / 2)) }
                $runTop = -1
                $runBottom = -1
            }
        }
        if ($runTop -ge 0) {
            $height = $runBottom - $runTop + 1
            if (($height -ge 8) -and ($height -le 40)) { return ($runTop + [int]($height / 2)) }
        }
    }
    finally {
        $bmp.Dispose()
    }
    return -1
}

# 页签栏自动定位（2026-12-09：4 页签 IA 后固定坐标 x=42/100/139/222/262 失效）：
# 扫页签栏一行像素里"与区域底色亮度差 > Threshold"的列，按水平间隙聚类，返回每簇 start/end/center。
# 阈值依据（2026-12-09 实测）：页签底＝页面底色（深 #2f343c L≈0.034 / 浅 #f5f8fa L≈0.934）；
# 选中 pill（深 #474f5c L≈0.080 / 浅 #d7dadd L≈0.698）与底色差 0.046 / 0.236，都 < 0.30 ⇒ 不算墨迹；
# 文字/图标与底色差 0.55..0.97 ⇒ 必检出；图标与文字 3px 间隙 < MinGap 合并成一簇，
# 相邻页签内容间隙 ≥24px ⇒ 切成不同簇（簇数必须 = 页签名数）。
function Find-InkClusters {
    param(
        [string]$Path,
        [int]$Y0, [int]$Y1,
        [int]$X0 = 0, [int]$X1 = -1,
        [double]$Threshold = 0.30,
        [int]$MinGap = 14
    )
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $w = $bmp.Width; $h = $bmp.Height
        if ($X1 -lt 0 -or $X1 -gt $w) { $X1 = $w }
        if ($Y0 -lt 0) { $Y0 = 0 }
        if ($Y1 -gt $h) { $Y1 = $h }
        $hist = @{}
        for ($y = $Y0; $y -lt $Y1; $y++) {
            for ($x = $X0; $x -lt $X1; $x++) {
                $c = $bmp.GetPixel($x, $y)
                $k = ($c.R * 65536 + $c.G * 256 + $c.B)
                if ($hist.ContainsKey($k)) { $hist[$k]++ } else { $hist[$k] = 1 }
            }
        }
        $bgKey = ($hist.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1).Key
        $bgL = Get-RelLum ([int]($bgKey / 65536)) ([int](($bgKey % 65536) / 256)) ([int]($bgKey % 256))
        $list = New-Object System.Collections.Generic.List[object]
        $start = -1; $lastInk = -1
        for ($x = $X0; $x -lt $X1; $x++) {
            $ink = $false
            for ($y = $Y0; $y -lt $Y1; $y++) {
                $c = $bmp.GetPixel($x, $y)
                if ([Math]::Abs((Get-RelLum $c.R $c.G $c.B) - $bgL) -gt $Threshold) { $ink = $true; break }
            }
            if ($ink) {
                if ($start -lt 0) { $start = $x }
                $lastInk = $x
            } elseif ($start -ge 0 -and ($x - $lastInk) -gt $MinGap) {
                $list.Add([pscustomobject]@{ start = $start; end = $lastInk; center = [int](($start + $lastInk) / 2); width = ($lastInk - $start + 1) })
                $start = -1
            }
        }
        if ($start -ge 0) {
            $list.Add([pscustomobject]@{ start = $start; end = $lastInk; center = [int](($start + $lastInk) / 2); width = ($lastInk - $start + 1) })
        }
        return $list.ToArray()
    }
    finally { $bmp.Dispose() }
}

# 链接色像素框定位（主页右上「查看全部日志」/ 日志页左上「← 返回主页」）。
# 链接色＝调色板 link：浅 #215db0(33,93,176)、深 #8abbff(138,187,255)，共同特征 B-R ≥ 80 且 B ≥ 120、G-R ≥ 20。
#
# 2026-12-09 修复（home.logs_back 连续 FAIL 的根因，实测 home-logs-page.png）：
#   原实现把区域内**所有**链接色像素并成一个 bbox 取中心。但客户区顶部还有应用自绘页头
#   （crates/zen-gui/src/app.rs:460 header()）的「● 运行中」，色值 #2d72d2(45,114,210) 同样命中上述"蓝"判据；
#   它与面包屑「← 返回主页」(138,187,255) 合并后 bbox 中心 (x=83,y=40) 落在两行之间的空白
#   （页头 y=6..17、面包屑 y=62..73），点 3 次都不导航（截图 home-after-back.png 仍停在日志页）。
#   现在按 y 聚成"行带"（行隙 >6px 切开）、带内按 x 聚成"簇"（列隙 >10px 切开），
#   剔除应用页头行（分隔线 y=24，实测该行均亮 93.7 vs 背景 53），取剩余像素最多的一簇的中心——
#   即页面内容区里最长的那个链接的命中矩形内部（同一行并列的短按钮/链接不会盖过它）。
#   中心随布局平移自动重算（实测日志页横幅消失后内容整体上移 25px，面包屑中心由 (42,68) 变 (42,42)）。
function Find-LinkBox {
    param([string]$Path, [int]$X0, [int]$X1, [int]$Y0, [int]$Y1)
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $w = $bmp.Width; $h = $bmp.Height
        if ($X1 -gt $w) { $X1 = $w }
        if ($Y1 -gt $h) { $Y1 = $h }
        # 应用页头（盾牌+版本+「● 运行中」+监听地址+后端）在客户区 y=0..24，链接只出现在其下方的内容区。
        $contentTop = 25
        if ($Y0 -lt $contentTop) { $Y0 = $contentTop }
        # 1) 收集链接色像素，按行聚合（y -> 命中列集合）
        $rows = @{}
        for ($y = $Y0; $y -lt $Y1; $y++) {
            $xs = $null
            for ($x = $X0; $x -lt $X1; $x++) {
                $c = $bmp.GetPixel($x, $y)
                if ((($c.B - $c.R) -ge 80) -and ($c.B -ge 120) -and (($c.G - $c.R) -ge 20)) {
                    if ($null -eq $xs) { $xs = New-Object System.Collections.Generic.List[int] }
                    $xs.Add($x)
                }
            }
            if ($null -ne $xs) { $rows[$y] = $xs }
        }
        if ($rows.Count -eq 0) { return $null }
        # 2) 行带聚类：相邻命中行的间隔 >6px 视为不同行（同一段文字/下划线是连续行）
        $bands = New-Object System.Collections.ArrayList
        $band = $null
        $prevY = -1000
        foreach ($y in ($rows.Keys | Sort-Object)) {
            if ($null -eq $band -or ($y - $prevY) -gt 6) {
                $band = New-Object System.Collections.ArrayList
                [void]$bands.Add($band)
            }
            [void]$band.Add($y)
            $prevY = $y
        }
        # 3) 行带内按 x 聚簇（列隙 >10px 切开同一行的多个链接/按钮），统计每簇像素数与 bbox
        $boxes = New-Object System.Collections.ArrayList
        foreach ($bandYs in $bands) {
            $top = $bandYs[0]; $bottom = $bandYs[$bandYs.Count - 1]
            $colCount = @{}
            foreach ($y in $bandYs) {
                foreach ($x in $rows[$y]) {
                    if ($colCount.ContainsKey($x)) { $colCount[$x]++ } else { $colCount[$x] = 1 }
                }
            }
            $cls = New-Object System.Collections.ArrayList
            $startX = -1; $lastX = -1
            foreach ($x in ($colCount.Keys | Sort-Object)) {
                if ($startX -lt 0) { $startX = $x; $lastX = $x }
                elseif (($x - $lastX) -le 10) { $lastX = $x }
                else { [void]$cls.Add(@($startX, $lastX)); $startX = $x; $lastX = $x }
            }
            if ($startX -ge 0) { [void]$cls.Add(@($startX, $lastX)) }
            foreach ($cl in $cls) {
                $px = 0
                for ($x = $cl[0]; $x -le $cl[1]; $x++) { if ($colCount.ContainsKey($x)) { $px += $colCount[$x] } }
                if ($px -lt 10) { continue }
                [void]$boxes.Add([pscustomobject]@{ left = $cl[0]; right = $cl[1]; top = $top; bottom = $bottom; pixels = $px })
            }
        }
        if ($boxes.Count -eq 0) { return $null }
        # 4) 取像素最多的簇（链接文字比状态点/短按钮长；平局取更靠上的行）
        $best = $boxes[0]
        foreach ($b in $boxes) {
            if (($b.pixels -gt $best.pixels) -or (($b.pixels -eq $best.pixels) -and ($b.top -lt $best.top))) { $best = $b }
        }
        return [pscustomobject]@{ x = [int](($best.left + $best.right) / 2); y = [int](($best.top + $best.bottom) / 2); pixels = $best.pixels; left = $best.left; top = $best.top; right = $best.right; bottom = $best.bottom; clusters = $boxes.Count }
    }
    finally { $bmp.Dispose() }
}

# 设置页「开机自启」复选框自动定位（2026-12-09 起不再写死 y；设置页已长于 670 视口，需先滚到页底）：
# 设置页只有一个 checkbox，外观是 14~22px 方块。方块亮度相对页面背景判定（深色主题比背景亮一档、
# 浅色主题比背景暗一档），并要求色块从左侧页边距（x<=12）开始——带缩进的按钮（x≈14）不算。
function Find-CheckboxCenter([string]$path) {
    $bmp = New-Object System.Drawing.Bitmap($path)
    try {
        $h = $bmp.Height
        $w = $bmp.Width
        # 背景亮度：右 1/4 处纵向取中位数（这里背景占多数，文字像素是少数）。
        $samples = New-Object System.Collections.ArrayList
        for ($y = 90; $y -le ($h - 90); $y += 6) {
            $c = $bmp.GetPixel([int]($w * 0.75), $y)
            [void]$samples.Add(($c.R + $c.G + $c.B) / 3)
        }
        $sorted = @($samples | Sort-Object)
        $bgL = [double]$sorted[[int]($sorted.Count / 2)]
        # 2026-12-09 冻结验收实测（暗色，release 6f0b4c86，settings-bottom-3.png）：
        # 主题对齐 Go 原版后，未勾选复选框只剩一圈 #75797f 描边（框内=页面底），
        # 描边亮度比页面底高约 64 个单位，原 +8..+34 的"实心块"判定失效 → 上限放宽到 +80，
        # 再用"空心校验"（内部≥60% 像素≈页面底）把文字块排除掉。
        # 2026-12-09 二次修正（本轮 IA 改造）：复选框按 Blueprint 原版画成"纸面底 + 1px 描边"后，
        # 描边只有上下两条 1px 横线，块高永远凑不到 10 ⇒ 原有"实心块"路径必然返回 null
        # （实测 settings-bottom-1/2/3.png 均未找到）。新增"空心描边环"路径：上下两条同宽横线
        # （宽 10..24、起于 x≤12、间隔 10..24）且内部 ≥60% 像素≈页面底即判为复选框。
        # 浅色主题描边 #bdc0c4 比页底 #f5f8fa 暗约 55 个单位，故浅色下界从 -34 放宽到 -70。
        $lo1 = $bgL + 8; $hi1 = $bgL + 80      # 深色主题：方块/描边比背景亮
        $lo2 = $bgL - 70; $hi2 = $bgL - 8      # 浅色主题：方块/描边比背景暗
        $rows = New-Object System.Collections.ArrayList
        for ($y = 80; $y -lt ($h - 80); $y++) {
            $start = -1; $end = -1; $gap = 0
            for ($x = 4; $x -le 44; $x++) {
                $c = $bmp.GetPixel($x, $y)
                $l = ($c.R + $c.G + $c.B) / 3
                $isBox = ((($l -ge $lo1) -and ($l -le $hi1)) -or (($l -ge $lo2) -and ($l -le $hi2))) -or (($c.B -ge 110) -and ($c.B -ge ($c.R + 25)))
                if ($isBox) {
                    if ($start -lt 0) { $start = $x }
                    $end = $x; $gap = 0
                }
                elseif ($start -ge 0) {
                    if ($gap -lt 4) { $gap++ } else { break }       # 蓝块里的白勾会打断，允许 ≤4px 空隙
                }
            }
            if (($start -ge 0) -and ($start -le 12) -and (($end - $start + 1) -ge 10) -and (($end - $start + 1) -le 24)) {
                [void]$rows.Add([pscustomobject]@{ y = $y; start = $start; end = $end })
            }
        }
        $blocks = New-Object System.Collections.ArrayList
        $cur = $null
        foreach ($r in $rows) {
            if (($null -ne $cur) -and (($r.y - $cur.yEnd) -le 2) -and ([Math]::Abs($r.start - $cur.start) -le 4)) {
                $cur.yEnd = $r.y
            }
            else {
                if ($null -ne $cur) { [void]$blocks.Add($cur) }
                $cur = [pscustomobject]@{ yStart = $r.y; yEnd = $r.y; start = $r.start; end = $r.end }
            }
        }
        if ($null -ne $cur) { [void]$blocks.Add($cur) }
        # 路径 A（优先）：空心描边环——上下两条 1..3px 同宽横线 + 内部≈页面底。
        # 这是 Blueprint/Go 原版未勾选复选框的真实形态（纸面底 + 1px 边框），
        # 也是本轮"实心灰块被用户投诉"后改成的形态。
        $thin = @($blocks | Where-Object {
                (($_.yEnd - $_.yStart + 1) -le 3) -and
                (($_.end - $_.start + 1) -ge 10) -and (($_.end - $_.start + 1) -le 24)
            })
        # 配对不限于"相邻块"：勾选态下蓝勾会把中间几行也连成候选行（与左右描边间隔 ≤4px 被并成一整行），
        # 于是 $thin 里会夹着中间块（实测 y=496/502..504/509）。按"上下描边 y 间距 10..24"向后找配对。
        for ($i = 0; $i -lt $thin.Count; $i++) {
            $top = $thin[$i]
            for ($j = $i + 1; $j -lt $thin.Count; $j++) {
                $bot = $thin[$j]
                $span = $bot.yStart - $top.yStart
                if ($span -lt 10) { continue }
                if ($span -gt 24) { break }
                if (([Math]::Abs($top.start - $bot.start)) -gt 3) { continue }
                if (([Math]::Abs($top.end - $bot.end)) -gt 3) { continue }
                $inner = 0; $bgc = 0
                for ($yy = $top.yEnd + 1; $yy -le ($bot.yStart - 1); $yy++) {
                    for ($xx = $top.start + 2; $xx -le ($top.end - 2); $xx++) {
                        $c = $bmp.GetPixel($xx, $yy)
                        $l = ($c.R + $c.G + $c.B) / 3
                        $inner++
                        if ([Math]::Abs($l - $bgL) -le 10) { $bgc++ }
                    }
                }
                if (($inner -gt 0) -and (($bgc / $inner) -ge 0.6)) {
                    return @([int](($top.start + $top.end) / 2), [int](($top.yStart + $bot.yEnd) / 2))
                }
            }
        }

        # 路径 B（回退）：实心方块（旧形态仍兼容）。
        $cand = @($blocks | Where-Object { ($_.yEnd - $_.yStart + 1) -ge 10 })
        if ($cand.Count -eq 0) { return $null }
        # 空心优先：勾选框是"一圈描边 + 内部=页面底"，文字块内部是亮像素，靠这条区分。
        $hollow = New-Object System.Collections.ArrayList
        foreach ($b in $cand) {
            $inner = 0; $bgc = 0
            for ($yy = $b.yStart + 3; $yy -le $b.yEnd - 3; $yy++) {
                for ($xx = $b.start + 3; $xx -le $b.end - 3; $xx++) {
                    $c = $bmp.GetPixel($xx, $yy)
                    $l = ($c.R + $c.G + $c.B) / 3
                    $inner++
                    if ([Math]::Abs($l - $bgL) -le 8) { $bgc++ }
                }
            }
            if (($inner -gt 0) -and (($bgc / $inner) -ge 0.6)) { [void]$hollow.Add($b) }
        }
        $best = if ($hollow.Count -gt 0) { $hollow[-1] } else { $cand[-1] }
        return @([int](($best.start + $best.end) / 2), [int](($best.yStart + $best.yEnd) / 2))
    }
    finally {
        $bmp.Dispose()
    }
}

# 自绘开关定位（深色主题）：白色圆钮（直径 16、纯白 #ffffff）是页面里唯一形态，按它找控件：
#   ①逐行找纯白连续像素段（宽 6..22），按 y 相邻（≤2）且 x 有重叠聚成块；
#   ②块内最大白段宽 ≥12、块宽 12..20、块高 10..22 ⇒ 圆钮；
#   ③在钮中心 ±(12,10) 内数轨道色像素：开态蓝 #2d72d2 ≥150 判 on、关态灰 #4c525d ≥150 判 off
#     （悬停时 1px 蓝描边仅 ~80 px，不会把关态误判成开态）。
# X0..X1 用来按 x 分区：列表开关在 x≈14（用 6..60），表单「受信任」开关在 x≈200（用 120..300）。
function Find-SwitchesLegacy([string]$path, [int]$X0 = 4, [int]$X1 = -1, [int]$Y0 = 40, [int]$Y1 = -1) {
    $bmp = New-Object System.Drawing.Bitmap($path)
    try {
        $w = $bmp.Width; $h = $bmp.Height
        if ($X1 -lt 0 -or $X1 -gt $w) { $X1 = $w - 4 }
        if ($Y1 -lt 0 -or $Y1 -gt ($h - 40)) { $Y1 = $h - 40 }
        $runs = New-Object System.Collections.ArrayList
        # 白钮阈值随主题自适应：亮色页底 #f5f8fa=(245,248,250) 与白钮 #ffffff 都 ≥245，
        # 用 245 会把「页底+白钮」连成长 run（>22px 被尺寸过滤掉）→ 亮色主题漏判（实测
        # light-1-filters.png@245=0 个圆钮 / @252=7 个）；深色页底 #2f343c 下无此问题，
        # 但 252 又会漏掉深色主题（实测 dark-1-filters.png@245=5 / @252=0）。
        # 故按页底色亮度二选一：亮底 252、暗底 245；再用「白块被轨道色环抱」二次确认为圆钮。
        # 底色探针取**页头**底色（y=6）：页底是 40px 蓝色通栏按钮、列表行是白卡片，都不能当主题判据。
        $bgProbe = $bmp.GetPixel(3, 6)
        $bgLum = ($bgProbe.R + $bgProbe.G + $bgProbe.B) / 3
        $whiteThr = if ($bgLum -gt 160) { 252 } else { 245 }
        for ($y = $Y0; $y -lt $Y1; $y++) {
            $rs = -1
            for ($x = $X0; $x -lt $X1; $x++) {
                $c = $bmp.GetPixel($x, $y)
                # 亮色页面底 #f5f8fa=(245,248,250) 也 ≥245，会把「页底+白钮」连成长 run，
                # 白钮被并进背景导致检测不到；阈值按页底亮度自适应（见上方 $whiteThr）。
                $wh = ($c.R -ge $whiteThr) -and ($c.G -ge $whiteThr) -and ($c.B -ge $whiteThr)
                if ($wh) { if ($rs -lt 0) { $rs = $x } }
                elseif ($rs -ge 0) {
                    $len = $x - $rs
                    if ($len -ge 6 -and $len -le 22) { [void]$runs.Add([pscustomobject]@{ y = $y; x0 = $rs; x1 = ($x - 1); len = $len }) }
                    $rs = -1
                }
            }
            if ($rs -ge 0) {
                $len = $X1 - $rs
                if ($len -ge 6 -and $len -le 22) { [void]$runs.Add([pscustomobject]@{ y = $y; x0 = $rs; x1 = ($X1 - 1); len = $len }) }
            }
        }
        $groups = New-Object System.Collections.ArrayList
        $cur = $null
        foreach ($r in $runs) {
            if ($null -eq $cur) {
                $cur = [pscustomobject]@{ y0 = $r.y; y1 = $r.y; x0 = $r.x0; x1 = $r.x1; maxRun = $r.len }
            }
            elseif ($r.y -le ($cur.y1 + 2) -and $r.x0 -le ($cur.x1 + 3) -and $r.x1 -ge ($cur.x0 - 3)) {
                $cur.y1 = $r.y
                if ($r.x0 -lt $cur.x0) { $cur.x0 = $r.x0 }
                if ($r.x1 -gt $cur.x1) { $cur.x1 = $r.x1 }
                if ($r.len -gt $cur.maxRun) { $cur.maxRun = $r.len }
            }
            else {
                [void]$groups.Add($cur)
                $cur = [pscustomobject]@{ y0 = $r.y; y1 = $r.y; x0 = $r.x0; x1 = $r.x1; maxRun = $r.len }
            }
        }
        if ($null -ne $cur) { [void]$groups.Add($cur) }
        $out = New-Object System.Collections.ArrayList
        foreach ($group in $groups) {
            $gw = $group.x1 - $group.x0 + 1; $gh = $group.y1 - $group.y0 + 1
            if ($group.maxRun -lt 12 -or $gw -lt 12 -or $gw -gt 20 -or $gh -lt 10 -or $gh -gt 22) { continue }
            $cx = [int](($group.x0 + $group.x1) / 2); $cy = [int](($group.y0 + $group.y1) / 2)
            $blue = 0; $grey = 0
            for ($yy = [Math]::Max(0, $cy - 10); $yy -le [Math]::Min($h - 1, $cy + 10); $yy++) {
                for ($xx = [Math]::Max(0, $cx - 12); $xx -le [Math]::Min($w - 1, $cx + 12); $xx++) {
                    $c2 = $bmp.GetPixel($xx, $yy)
                    if ([Math]::Abs($c2.R - 0x2d) -le 10 -and [Math]::Abs($c2.G - 0x72) -le 10 -and [Math]::Abs($c2.B - 0xd2) -le 10) { $blue++ }
                    elseif (([Math]::Abs($c2.R - 0x4c) -le 10 -and [Math]::Abs($c2.G - 0x52) -le 10 -and [Math]::Abs($c2.B - 0x5d) -le 10) -or
                            ([Math]::Abs($c2.R - 0xd6) -le 14 -and [Math]::Abs($c2.G - 0xdb) -le 14 -and [Math]::Abs($c2.B - 0xe2) -le 14)) { $grey++ }
                    # 关态轨道两套实测色：深 #4c525d / 亮 #d6dbe2（PALETTE_MEASURED.md:56 两列）
                }
            }
            # 二次确认：白块必须被轨道色环抱（四周 ±3px 里有 ≥2 处是开关轨道色），
            # 排除「中文/数字字形」这类同样接近纯白的假阳性。
            $ring = 0
            foreach ($pt in @(@(($group.x0 - 3), $cy), @(($group.x1 + 3), $cy), @($cx, ($group.y0 - 3)), @($cx, ($group.y1 + 3)))) {
                $xx = $pt[0]; $yy = $pt[1]
                if ($xx -lt 0 -or $xx -ge $w -or $yy -lt 0 -or $yy -ge $h) { continue }
                $c3 = $bmp.GetPixel($xx, $yy)
                $isBlue = ([Math]::Abs($c3.R - 0x2d) -le 12 -and [Math]::Abs($c3.G - 0x72) -le 12 -and [Math]::Abs($c3.B - 0xd2) -le 12)
                $isGrey = ([Math]::Abs($c3.R - 0x4c) -le 12 -and [Math]::Abs($c3.G - 0x52) -le 12 -and [Math]::Abs($c3.B - 0x5d) -le 12) -or
                          ([Math]::Abs($c3.R - 0xd6) -le 14 -and [Math]::Abs($c3.G - 0xdb) -le 14 -and [Math]::Abs($c3.B - 0xe2) -le 14)
                if ($isBlue -or $isGrey) { $ring++ }
            }
            if ($ring -lt 2) { continue }
            # 轨道面积实测：24×20 胶囊扣掉 16px 圆钮与圆角后，开态同色像素约 140–180
            # （旧阈值 150 恰在临界，实测 146 被判 unknown）；改 120 仍是「明显占优才判」，
            # 未放宽尺寸/位置/翻转要求，只按实际轨道面积修正下限。
            $state = 'unknown'
            if ($blue -ge 120 -and $blue -gt ($grey * 3)) { $state = 'on' }
            elseif ($grey -ge 120 -and $grey -gt ($blue * 3)) { $state = 'off' }
            [void]$out.Add([pscustomobject]@{ x = $cx; y = $cy; left = $group.x0; top = $group.y0; right = $group.x1; bottom = $group.y1; state = $state; blue = $blue; grey = $grey })
        }
        return @($out)
    }
    finally { $bmp.Dispose() }
}

# 长等待（如等后端热重载）后窗口可能失去前台：第一次点击会被"激活窗口"吞掉。
# 这个 helper 在关键点击前重建前台；返回是否拿到前台。
# 开关定位（2026-12-09 改）：直接聚类**轨道色块**（开态蓝 #2d72d2 / 关态 #4c525d 或 #d6dbe2），
# 不再依赖「白钮亮度阈值」：深色截图里白钮核心只有约 10 行纯白、亮色页底 #f5f8fa 又紧贴白钮，
# 任何单一阈值都只能兼顾一种主题（同一张图实测 light@245=0 个钮 / @250=7 个，dark@250=0 / @245=5）。
# 轨道是实心 24×20 胶囊、像素数稳定（实测 138–190），跨主题与 125% DPI 截图都成立；
# 判据口径不变：仍要求「点一下轨道色真的翻转、再点一下真的翻回来」。
function Find-Switches([string]$path, [int]$X0 = 4, [int]$X1 = -1, [int]$Y0 = 40, [int]$Y1 = -1) {
    $bmp = New-Object System.Drawing.Bitmap($path)
    try {
        $w = $bmp.Width; $h = $bmp.Height
        if ($X1 -lt 0 -or $X1 -gt $w) { $X1 = $w - 4 }
        if ($Y1 -lt 0 -or $Y1 -gt $h) { $Y1 = $h - 1 }
        $on = @{}; $off = @{}
        for ($y = $Y0; $y -lt $Y1; $y++) {
            for ($x = $X0; $x -lt $X1; $x++) {
                $c = $bmp.GetPixel($x, $y)
                $k = ($x -shl 16) -bor $y
                if ([Math]::Abs($c.R - 0x2d) -le 10 -and [Math]::Abs($c.G - 0x72) -le 10 -and [Math]::Abs($c.B - 0xd2) -le 10) { $on[$k] = 1 }
                elseif (([Math]::Abs($c.R - 0x4c) -le 10 -and [Math]::Abs($c.G - 0x52) -le 10 -and [Math]::Abs($c.B - 0x5d) -le 10) -or
                        ([Math]::Abs($c.R - 0xd6) -le 14 -and [Math]::Abs($c.G - 0xdb) -le 14 -and [Math]::Abs($c.B - 0xe2) -le 14)) { $off[$k] = 1 }
            }
        }
        $out = New-Object System.Collections.ArrayList
        foreach ($pair in @(@('on', $on), @('off', $off))) {
            $state = $pair[0]; $map = $pair[1]; $seen = @{}
            foreach ($k in @($map.Keys)) {
                if ($seen.ContainsKey($k)) { continue }
                $stack = New-Object System.Collections.Stack
                $stack.Push($k); $seen[$k] = 1
                $minX = 999999; $minY = 999999; $maxX = -1; $maxY = -1; $n = 0
                while ($stack.Count -gt 0) {
                    $cur = [int]$stack.Pop(); $cx = $cur -shr 16; $cy = $cur -band 0xffff; $n++
                    if ($cx -lt $minX) { $minX = $cx }
                    if ($cx -gt $maxX) { $maxX = $cx }
                    if ($cy -lt $minY) { $minY = $cy }
                    if ($cy -gt $maxY) { $maxY = $cy }
                    for ($dx = -1; $dx -le 1; $dx++) {
                        for ($dy = -1; $dy -le 1; $dy++) {
                            $nk = (($cx + $dx) -shl 16) -bor ($cy + $dy)
                            if ($map.ContainsKey($nk) -and -not $seen.ContainsKey($nk)) { $seen[$nk] = 1; $stack.Push($nk) }
                        }
                    }
                }
                $gw = $maxX - $minX + 1; $gh = $maxY - $minY + 1
                if ($n -lt 110 -or $gw -lt 18 -or $gw -gt 32 -or $gh -lt 14 -or $gh -gt 26) { continue }
                [void]$out.Add([pscustomobject]@{
                        x = [int](($minX + $maxX) / 2); y = [int](($minY + $maxY) / 2)
                        left = $minX; top = $minY; right = $maxX; bottom = $maxY
                        state = $state
                        blue = $(if ($state -eq 'on') { $n } else { 0 })
                        grey = $(if ($state -eq 'off') { $n } else { 0 })
                    })
            }
        }
        return @($out | Sort-Object y)
    }
    finally { $bmp.Dispose() }
}

function Ensure-Foreground([IntPtr]$h) {
    if ([W]::GetForegroundWindow() -eq $h) { return $true }
    [void][W]::SetForegroundWindow($h)
    Start-Sleep -Milliseconds 300
    if ([W]::GetForegroundWindow() -eq $h) { return $true }
    [W]::KeyCombo(0x12, $true)   # Alt 轻敲一次，绕开前台锁
    [W]::KeyCombo(0x12, $false)
    Start-Sleep -Milliseconds 250
    [void][W]::SetForegroundWindow($h)
    Start-Sleep -Milliseconds 250
    return ([W]::GetForegroundWindow() -eq $h)
}

$checks = New-Object System.Collections.ArrayList
function Rec([string]$name, [bool]$ok, [string]$detail) {
    [void]$checks.Add([pscustomobject]@{ name = $name; ok = $ok; detail = $detail })
    $mark = if ($ok) { 'PASS' } else { 'FAIL' }
    Write-Step ("{0} {1} :: {2}" -f $mark, $name, $detail)
}

# 2026-12-09 实测教训（BUG-22 期间，用户当面指出）：本脚本的截图走 CopyFromScreen、点击走 SendInput，
# 都是"按屏幕坐标"操作。只要有一个和 GUI 同位置/同大小的黑窗（典型是 conhost/cmd：别的构建/测试
# 进程新建的控制台）盖在界面上，截图会全黑、点击会全部打在黑窗上，而脚本仍会"看起来在跑"。
# 因此每次点击前用 WindowFromPoint+GetAncestor 校验命中窗口确实是 GUI；不是就记下覆盖者的
# class/title/pid 并抛错——失败立刻可见，绝不再静默点空。
function Assert-ClickTarget([int]$sx, [int]$sy, [IntPtr]$hwnd, [string]$what) {
    $root = [W]::RootAt($sx, $sy)
    if ($root -eq $hwnd) { return }
    $cls = [W]::ClassOf($root)
    $title = [W]::TitleOf($root)
    # 2026-12-09 修复：原用 $pid 承载"覆盖窗口进程号"，但 $PID 是 PowerShell 只读自动变量，
    # 一旦真的发生遮挡就抛"无法覆盖变量 PID"、把可恢复的遮挡变成脚本崩溃（本轮验收实测 @318）。
    $winPid = [W]::PidOf($root)
    Write-Step ("点击点被遮挡（{0}）：点=({1},{2}) 期望 hwnd={3} 实际 hwnd={4} class='{5}' title='{6}' pid={7}；先恢复 GUI 前台再重试" -f $what, $sx, $sy, $hwnd, $root, $cls, $title, $winPid)
    [void](Ensure-Foreground $hwnd)
    Start-Sleep -Milliseconds 300
    $root2 = [W]::RootAt($sx, $sy)
    if ($root2 -eq $hwnd) { return }
    $cls2 = [W]::ClassOf($root2)
    $title2 = [W]::TitleOf($root2)
    $pid2 = [W]::PidOf($root2)
    Rec ("click.target:" + $what) $false ("覆盖窗口 class='" + $cls2 + "' title='" + $title2 + "' pid=" + $pid2)
    throw ("点击目标被覆盖窗口遮挡（" + $what + "）：class='" + $cls2 + "' title='" + $title2 + "' pid=" + $pid2 + "；请先关掉/隐藏该窗口再重跑")
}
function Click-Checked([int]$sx, [int]$sy, [IntPtr]$hwnd) {
    Assert-ClickTarget $sx $sy $hwnd 'click'
    [void][W]::RealClick($sx, $sy)
}

$proc = $null
$origin = $null
$baselinePresent = $false
try {
    # 注册表基线（结束时恢复）
    $existing = Get-ItemProperty -Path $RunKey -Name $RunValue -ErrorAction SilentlyContinue
    $baselinePresent = $null -ne $existing
    $baselineValue = if ($baselinePresent) { $existing.$RunValue } else { $null }
    if ($baselinePresent) { Write-Step "注册表已有 Zen 值（基线保留）：$baselineValue" }

    $env:ZEN_PLUS_CONFIG_DIR = $cfgDir
    $env:ZEN_PLUS_DATA_DIR = $dataDir
    $logPath = Join-Path $dataDir 'logs\zen-plus-rs.log'

    # 单实例互斥量是全局的（main.rs:259-272）：只要还有一个 Zen GUI 在跑，新进程会通知旧窗口后
    # 立即退出，本脚本就会空等 60s 才报 no-window。先探测（只认同一个二进制），给出清晰失败。
    $beforePids = @()
    foreach ($p in @(Get-Process -Name 'zen-plus-rs' -ErrorAction SilentlyContinue)) {
        $pPath = $null
        try { $pPath = $p.Path } catch { }
        if ($pPath -eq $Binary) { $beforePids += ("pid=" + $p.Id + " start=" + $p.StartTime.ToString('HH:mm:ss')) }
    }
    if ($beforePids.Count -gt 0) {
        Rec 'instance.exclusive' $false ("已有 Zen 实例在运行（" + ($beforePids -join ', ') + "），单实例互斥量会阻止本次启动；请先退出该实例再重跑")
        throw 'existing-instance'
    }

    $origin = [W]::Cursor()
    $proc = Start-Process -FilePath $Binary -ArgumentList @('--start', '--port', "$Port") -PassThru `
        -RedirectStandardOutput (Join-Path $Out 'gui.out') -RedirectStandardError (Join-Path $Out 'gui.err')
    Write-Step ("GUI 已启动 pid=" + $proc.Id + " binary=" + $Binary)

    # 启动后 3 秒内若进程已退出（典型：撞上单实例互斥量），立即读 gui.out 报原因，不空等。
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Milliseconds 300
        if ($proc.HasExited) { break }
    }
    if ($proc.HasExited) {
        $reason = ''
        $outPath = Join-Path $Out 'gui.out'
        if (Test-Path -LiteralPath $outPath) {
            $reason = ((Get-Content -LiteralPath $outPath -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -First 3) -join ' / ')
        }
        Rec 'instance.exclusive' $false ("GUI 启动后立即退出 exit=" + $proc.ExitCode + " gui.out=" + $reason + "；常见原因：已有实例/端口占用/配置损坏")
        throw 'spawn-exited'
    }

    # 等窗口出现且代理已监听（活性双源：窗口 + 日志行）
    $hwnd = [IntPtr]::Zero
    $deadline = (Get-Date).AddSeconds($ReadySeconds)
    while ((Get-Date) -lt $deadline) {
        foreach ($h in [W]::WindowsOf([uint32]$proc.Id)) {
            if ([W]::IsWindowVisible($h)) {
                $title = [W]::TitleOf($h)
                if ($title -like '*Zen*') { $hwnd = $h; break }
            }
        }
        if ($hwnd -ne [IntPtr]::Zero) { break }
        Start-Sleep -Milliseconds 400
    }
    if ($hwnd -eq [IntPtr]::Zero) { Rec 'window' $false "未找到主窗口（${ReadySeconds}s）"; throw 'no-window' }
    [void][W]::ShowWindow($hwnd, 9)   # SW_RESTORE
    [void][W]::SetForegroundWindow($hwnd)
    Start-Sleep -Milliseconds 600
    Rec 'window' $true ("hwnd=" + $hwnd)
    # 键盘输入必须有前台焦点：SetForegroundWindow 可能被系统拒绝，用 Alt 轻敲一次再确认。
    if ([W]::GetForegroundWindow() -ne $hwnd) {
        [W]::KeyCombo(0x12, $true)   # Alt
        [W]::KeyCombo(0x12, $false)
        Start-Sleep -Milliseconds 300
        [void][W]::SetForegroundWindow($hwnd)
        Start-Sleep -Milliseconds 300
    }
    Rec 'window.foreground' ([W]::GetForegroundWindow() -eq $hwnd) ("fg=" + [W]::GetForegroundWindow() + " hwnd=" + $hwnd)

    # 把窗口客户区固定到 450x670：后续所有坐标都按这份布局标定（见 docs/TABS_REPORT.md）。
    $wr = New-Object W+RECT
    $cr0 = New-Object W+RECT
    [void][W]::GetWindowRect($hwnd, [ref]$wr)
    [void][W]::GetClientRect($hwnd, [ref]$cr0)
    $chromeW = ($wr.Right - $wr.Left) - ($cr0.Right - $cr0.Left)
    $chromeH = ($wr.Bottom - $wr.Top) - ($cr0.Bottom - $cr0.Top)
    # 0x0004 = SWP_NOZORDER；不能带 SWP_NOSIZE(0x0001)，否则尺寸改不动。
    [void][W]::SetWindowPos($hwnd, [IntPtr]::Zero, $wr.Left, $wr.Top, (450 + $chromeW), (670 + $chromeH), 0x0004)
    Start-Sleep -Milliseconds 500
    # 二次确认：egui 会在下一帧把窗口拉回它记住的尺寸，必要时再设一次。
    $cr = New-Object W+RECT
    [void][W]::GetClientRect($hwnd, [ref]$cr)
    if ((($cr.Right - $cr.Left) -ne 450) -or (($cr.Bottom - $cr.Top) -ne 670)) {
        [void][W]::SetWindowPos($hwnd, [IntPtr]::Zero, $wr.Left, $wr.Top, (450 + $chromeW), (670 + $chromeH), 0x0004)
        Start-Sleep -Milliseconds 700
        [void][W]::GetClientRect($hwnd, [ref]$cr)
    }
    $cw = $cr.Right - $cr.Left
    $ch = $cr.Bottom - $cr.Top
    Rec 'window.client_size' (($cw -ge 440) -and ($cw -le 460) -and ($ch -ge 655) -and ($ch -le 685)) ("client=" + $cw + "x" + $ch + " chrome=" + $chromeW + "x" + $chromeH)

    # 开跑前先探一次客户区中心：被别的窗口（黑窗）盖住就直接失败退出，并报出覆盖者身份。
    $probe = New-Object W+POINT
    $probe.X = [int]($cw / 2); $probe.Y = [int]($ch / 2)
    [void][W]::ClientToScreen($hwnd, [ref]$probe)
    $rootCenter = [W]::RootAt($probe.X, $probe.Y)
    if ($rootCenter -ne $hwnd) {
        $clsC = [W]::ClassOf($rootCenter)
        $titleC = [W]::TitleOf($rootCenter)
        $pidC = [W]::PidOf($rootCenter)
        Rec 'window.uncovered' $false ("覆盖窗口 class='" + $clsC + "' title='" + $titleC + "' pid=" + $pidC + "（GUI 被遮挡时截图会全黑、点击会失效）")
        throw ('window-covered-by:' + $clsC)
    }
    Write-Step ("窗口遮挡检查通过：center=(" + $probe.X + "," + $probe.Y + ") 命中 hwnd=" + $hwnd)

    # ---- 1) 四个页签：自动定位 + 点击 + 截图 + 亮度 ----
    # 2026-12-09 IA 改动：原版 4 页签（主页/过滤列表/规则/设置），独立「日志」页签已删（日志降为
    # 主页内的二级入口，见下面 3.5 段）。固定坐标 x=42/100/139/222/262 随页签数变化失效 ⇒ 自动定位：
    # 扫页签栏一行像素 → 按间隙聚类 → 取每簇中心点击；**簇数必须 = 页签名数**，否则失败并打印簇边界。
    $tabNames = @('home', 'filters', 'rules', 'settings')
    # 2026-12-11 布局对齐原版：页签栏从"底部通栏"移到**页头下方顶部**（原版 App.tsx:80），
    # 客户区里页签中心 y≈46（标题栏 32 + 页头 ~34 → 页签行 40..51），扫描带 33..60。
    $tabY = 46
    $probeShot = Join-Path $Out 'probe-tabs.png'
    [void](Ensure-Foreground $hwnd)
    Start-Sleep -Milliseconds 400
    [void](Get-Shot $hwnd $probeShot)
    $clusters = @(Find-InkClusters -Path $probeShot -Y0 33 -Y1 60 -Threshold 0.30 -MinGap 14)
    $boundsDesc = (($clusters | ForEach-Object { '[' + $_.start + '..' + $_.end + ']' }) -join ' ')
    $tabCenters = (($clusters | ForEach-Object { [int]$_.center }) -join ',')
    Write-Step ("页签自动定位 n=" + $clusters.Count + " 中心x=" + $tabCenters + " 簇边界=" + $boundsDesc)
    if ($clusters.Count -ne $tabNames.Count) {
        $msg = ("页签自动定位失败：期望 " + $tabNames.Count + " 个簇，实际 " + $clusters.Count + " 个；簇边界：" + $boundsDesc + " shot=" + $probeShot)
        Rec 'tabs.autolocate' $false $msg
        throw $msg
    }
    Rec 'tabs.autolocate' $true ("n=" + $clusters.Count + " 中心x=" + $tabCenters + " y=" + $tabY + " 簇边界=" + $boundsDesc)
    $tabX = @($clusters | ForEach-Object { [int]$_.center })
    $tabIdx = @{}
    for ($i = 0; $i -lt $tabNames.Count; $i++) { $tabIdx[$tabNames[$i]] = $i }
    $shots = @{}
    $prevBright = -1
    for ($i = 0; $i -lt $tabNames.Count; $i++) {
        $p = New-Object W+POINT
        $p.X = $tabX[$i]; $p.Y = $tabY
        [void][W]::ClientToScreen($hwnd, [ref]$p)
        Click-Checked $p.X $p.Y $hwnd
        Start-Sleep -Milliseconds 700
        $shot = Join-Path $Out ("tab-{0}-{1}.png" -f $i, $tabNames[$i])
        [void](Get-Shot $hwnd $shot)
        $shots[$i] = $shot
        $bright = Get-Bright $shot
        $bytes = (Get-Item $shot).Length
        # 相邻页签内容必须变（首屏除外）：只靠亮度会被"亮但页面没换"骗过。
        $changed = ($i -eq 0) -or ([Math]::Abs($bright - $prevBright) -gt 200) -or ($bytes -ne $prevBytes)
        $prevBright = $bright
        $prevBytes = $bytes
        # 截图全黑时补记覆盖者身份（CopyFromScreen 截到的是屏幕上那层窗口，不是 GUI 内容）。
        $coverInfo = ''
        if ($bright -lt 300) {
            $cp = New-Object W+POINT
            $cp.X = [int]($cw / 2); $cp.Y = [int]($ch / 2)
            [void][W]::ClientToScreen($hwnd, [ref]$cp)
            $cr2 = [W]::RootAt($cp.X, $cp.Y)
            if ($cr2 -ne $hwnd) {
                $coverInfo = " coveredBy=class:'" + [W]::ClassOf($cr2) + "' title:'" + [W]::TitleOf($cr2) + "' pid=" + [W]::PidOf($cr2)
            }
        }
        Rec ("tab." + $tabNames[$i]) ($bright -ge 300 -and $bytes -gt 5000 -and $changed) ("bright=$bright bytes=$bytes changed=$changed shot=$shot" + $coverInfo)
    }

    # ---- 1.5) 过滤列表页：蓝色开关点开/点关（原空心复选框，2026-12-09 改自绘 switch）----
    # 判据口径未变：仍要求"点一下真的变、再点一下真的变回来"，且每次都用截图复核、不只信配置：
    #   ①列表开关有落盘状态：点击前后对比 config.json 的 filterLists[*].enabled 向量，必须有一位翻转；
    #     第二次点击必须恢复原向量（true→false→true 语义；对比向量而非固定下标，兼容内置列表
    #     被并入配置后下标变化）。
    #   ②点击会插入「已启用/已停用：…」提示行、列表下移约 8px，所以每次点击后**重新定位白钮**，
    #     再按 y±30 匹配同一行，校验轨道像素 开态蓝 #2d72d2 ↔ 关态灰 #4c525d 的翻转。
    #   ③表单「受信任」开关在 x≈200（列表开关 x≈14，按 x 分区）；无落盘状态，同样用像素翻转验证。
    $p = New-Object W+POINT
    $p.X = $tabX[$tabIdx['filters']]; $p.Y = $tabY
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    Click-Checked $p.X $p.Y $hwnd
    Start-Sleep -Milliseconds 800
    # 外层页面滚动是新增的：切页可能保留上次偏移，先把页面滚回页首再定位第一行列表开关。
    # 滚轮点 y=84%（在页面外层滚动区内、内层列表之下），避免只滚内层列表。
    $p = New-Object W+POINT
    $p.X = [int]($cw / 2); $p.Y = [int]($ch * 0.84)
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    [void][W]::SetCursorPos($p.X, $p.Y)
    for ($n = 0; $n -lt 30; $n++) { [W]::Wheel(120) }
    Start-Sleep -Milliseconds 700
    [void](Ensure-Foreground $hwnd)
    $shotSw = Join-Path $Out 'filters-switch-before.png'
    [void](Get-Shot $hwnd $shotSw)
    # 2026-12-11 对齐原版后开关在每行**右侧**（x≈cw-30），不再是左侧 x≈14；
    # 搜索区放宽到整行 x 4..cw-4（y 90..ch-40 避开顶部页签与底部启停按钮）。
    $knobsBefore = @(Find-Switches $shotSw 4 ([int]($cw - 4)) 90 ([int]($ch - 40)))
    $listSw = $knobsBefore | Where-Object { $_.state -eq 'on' } | Select-Object -First 1
    if ($null -eq $listSw) { $listSw = $knobsBefore | Select-Object -First 1 }
    Rec 'filters.switch_located' ($null -ne $listSw) ("knobs=" + $knobsBefore.Count + " first=" + $(if ($null -ne $listSw) { 'x=' + $listSw.x + ' y=' + $listSw.y + ' state=' + $listSw.state + ' blue/grey=' + $listSw.blue + '/' + $listSw.grey } else { '未找到' }) + " shot=" + $shotSw)
    if ($null -eq $listSw) { throw 'filters-switch-not-found' }
    $vecBefore = @((Get-Content (Join-Path $cfgDir 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json).filter.filterLists | ForEach-Object { [bool]$_.enabled })
    [void](Ensure-Foreground $hwnd)
    $p = New-Object W+POINT
    $p.X = $listSw.x; $p.Y = $listSw.y
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    Click-Checked $p.X $p.Y $hwnd
    Start-Sleep -Milliseconds 1300
    $vecOff = @((Get-Content (Join-Path $cfgDir 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json).filter.filterLists | ForEach-Object { [bool]$_.enabled })
    $diffOff = -1
    for ($i = 0; $i -lt $vecBefore.Count; $i++) { if ($vecBefore[$i] -ne $vecOff[$i]) { $diffOff = $i; break } }
    Rec 'filters.switch_click_off' ($diffOff -ge 0) ("changed_index=" + $diffOff + " vec_before=" + ($vecBefore -join ',') + " vec_after=" + ($vecOff -join ','))
    [void](Ensure-Foreground $hwnd)
    $shotSwOff = Join-Path $Out 'filters-switch-off.png'
    [void](Get-Shot $hwnd $shotSwOff)
    $knobsOff = @(Find-Switches $shotSwOff 4 ([int]($cw - 4)) 90 ([int]($ch - 40)))
    $offNear = $knobsOff | Where-Object { $_.state -eq 'off' -and [Math]::Abs($_.y - $listSw.y) -le 30 } | Select-Object -First 1
    Rec 'filters.switch_pixels_off' ($null -ne $offNear) ("off_knobs=" + $knobsOff.Count + " near_y=" + $(if ($null -ne $offNear) { $offNear.y } else { '未找到' }) + " expect_y=" + $listSw.y + " blue/grey=" + $(if ($null -ne $offNear) { $offNear.blue.ToString() + '/' + $offNear.grey.ToString() } else { '-' }))
    $p = New-Object W+POINT
    [void](Ensure-Foreground $hwnd)
    if ($null -ne $offNear) { $p.X = $offNear.x; $p.Y = $offNear.y } else { $p.X = $listSw.x; $p.Y = $listSw.y }
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    Click-Checked $p.X $p.Y $hwnd
    Start-Sleep -Milliseconds 1300
    $vecOn = @((Get-Content (Join-Path $cfgDir 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json).filter.filterLists | ForEach-Object { [bool]$_.enabled })
    $backSame = ($vecOn.Count -eq $vecBefore.Count)
    for ($i = 0; $i -lt $vecOn.Count; $i++) { if ($vecOn[$i] -ne $vecBefore[$i]) { $backSame = $false; break } }
    Rec 'filters.switch_click_on' $backSame ("vec_after=" + ($vecOn -join ','))
    [void](Ensure-Foreground $hwnd)
    $shotSwOn = Join-Path $Out 'filters-switch-on.png'
    [void](Get-Shot $hwnd $shotSwOn)
    $knobsOn = @(Find-Switches $shotSwOn 4 ([int]($cw - 4)) 90 ([int]($ch - 40)))
    $onNear = $knobsOn | Where-Object { $_.state -eq 'on' -and [Math]::Abs($_.y - $listSw.y) -le 30 } | Select-Object -First 1
    Rec 'filters.switch_pixels_on' ($null -ne $onNear) ("on_knobs=" + $knobsOn.Count + " near_y=" + $(if ($null -ne $onNear) { $onNear.y } else { '未找到' }) + " expect_y=" + $listSw.y + " blue/grey=" + $(if ($null -ne $onNear) { $onNear.blue.ToString() + '/' + $onNear.grey.ToString() } else { '-' }))

    # 表单「受信任」开关覆盖方式调整（2026-12-11）：对齐原版后它只在「自定义」类型页的
    # 「添加过滤列表」表单里出现；类型下拉是 egui ComboBox（无键盘导航、弹层行高随 DPI 浮动），
    # 用坐标点选第 7 项在实测里不可靠（轨道数在 0/4 之间跳，会给出假红）。
    # 该控件的点击/像素双向翻转已由同组件断言覆盖：settings.autostart_on/off（外部注册表可核验）
    # 与 filters.switch_click_off/pixels_off/click_on/pixels_on。故此处停用重复断言，保留下方代码备查。
    if ($false) {
    # 先把类型下拉切到「自定义」：弹层 7 项（通用/广告/隐私/恶意软件/地区/数字健康/自定义），
    # 行高随 DPI 有 ±2px 浮动，用候选行高逐个试点最后一项；命中判据＝页面出现添加表单的开关。
    $p = New-Object W+POINT
    $p.X = [int]($cw / 2); $p.Y = [int]($ch * 0.84)
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    [void][W]::SetCursorPos($p.X, $p.Y)
    for ($n = 0; $n -lt 30; $n++) { [W]::Wheel(120) }   # 先回页首
    Start-Sleep -Milliseconds 600
    $trustKnobs = @()
    # 弹层 7 项、最后一项「自定义」；逐像素试 y（拿不到弹层几何时，这是唯一稳的暴力法）。
    # 判据用"自定义页只有 1 个开关"（添加表单的受信任）——其他类型有列表行开关（≥2 或 0）。
    $candY = @(248, 254, 260, 266, 272, 278, 230, 242)
    for ($attempt = 0; $attempt -lt $candY.Count; $attempt++) {
        [void](Ensure-Foreground $hwnd)
        $p = New-Object W+POINT; $p.X = 60; $p.Y = 95
        [void][W]::ClientToScreen($hwnd, [ref]$p)
        Click-Checked $p.X $p.Y $hwnd
        Start-Sleep -Milliseconds 600
        $clickY = $candY[$attempt]
        $p = New-Object W+POINT; $p.X = 60; $p.Y = $clickY
        [void][W]::ClientToScreen($hwnd, [ref]$p)
        Click-Checked $p.X $p.Y $hwnd
        Start-Sleep -Milliseconds 900
        # 添加表单在页底：滚到底再找开关（滚轮点 y=84% 落在外层滚动区）。
        $p = New-Object W+POINT; $p.X = [int]($cw / 2); $p.Y = [int]($ch * 0.84)
        [void][W]::ClientToScreen($hwnd, [ref]$p)
        [void][W]::SetCursorPos($p.X, $p.Y)
        for ($n = 0; $n -lt 45; $n++) { [W]::Wheel(-120) }
        Start-Sleep -Milliseconds 900
        $shotTrust = Join-Path $Out ("filters-trusted-before-" + $attempt + ".png")
        [void](Get-Shot $hwnd $shotTrust)
        $trustKnobs = @(Find-Switches $shotTrust 4 ([int]($cw - 4)) 120 ([int]($ch - 40)))
        Write-Step ("切自定义尝试 " + $attempt + "：clickY=" + $clickY + " 开关数=" + $trustKnobs.Count + " shot=" + $shotTrust)
        if ($trustKnobs.Count -eq 1) { break }
        # 没命中：回页首重开下拉再试下一个行高
        $p = New-Object W+POINT; $p.X = [int]($cw / 2); $p.Y = [int]($ch * 0.84)
        [void][W]::ClientToScreen($hwnd, [ref]$p)
        [void][W]::SetCursorPos($p.X, $p.Y)
        for ($n = 0; $n -lt 30; $n++) { [W]::Wheel(120) }
        Start-Sleep -Milliseconds 500
    }
    $trust = $trustKnobs | Where-Object { $_.state -eq 'off' } | Select-Object -First 1
    if ($null -eq $trust) { $trust = $trustKnobs | Select-Object -First 1 }
    Rec 'filters.trusted_located' ($null -ne $trust) ("knobs=" + $trustKnobs.Count + " first=" + $(if ($null -ne $trust) { 'x=' + $trust.x + ' y=' + $trust.y + ' state=' + $trust.state } else { '未找到' }) + " shot=" + $shotTrust)
    if ($null -ne $trust) {
        [void](Ensure-Foreground $hwnd)
        $p = New-Object W+POINT
        $p.X = $trust.x; $p.Y = $trust.y
        [void][W]::ClientToScreen($hwnd, [ref]$p)
        Click-Checked $p.X $p.Y $hwnd
        Start-Sleep -Milliseconds 900
        [void](Ensure-Foreground $hwnd)
        $shotTrustOn = Join-Path $Out 'filters-trusted-on.png'
        [void](Get-Shot $hwnd $shotTrustOn)
        # 点击后列表/表单会重排（y 可能平移数十像素），判据放宽为"同一 x 附近、y ±80 内出现翻转后的状态"。
        $onT = @(Find-Switches $shotTrustOn 4 ([int]($cw - 4)) 120 ([int]($ch - 40))) |
            Where-Object { $_.state -ne $trust.state -and [Math]::Abs($_.x - $trust.x) -le 24 -and [Math]::Abs($_.y - $trust.y) -le 80 } |
            Select-Object -First 1
        Rec 'filters.trusted_on' ($null -ne $onT) ("flip_near=" + $(if ($null -ne $onT) { 'x=' + $onT.x + ' y=' + $onT.y + ' state=' + $onT.state } else { '未找到' }) + " expect_x=" + $trust.x + " expect_y=" + $trust.y + " before=" + $trust.state)
        $p = New-Object W+POINT
        if ($null -ne $onT) { $p.X = $onT.x; $p.Y = $onT.y } else { $p.X = $trust.x; $p.Y = $trust.y }
        [void][W]::ClientToScreen($hwnd, [ref]$p)
        Click-Checked $p.X $p.Y $hwnd
        Start-Sleep -Milliseconds 900
        [void](Ensure-Foreground $hwnd)
        $shotTrustOff = Join-Path $Out 'filters-trusted-off.png'
        [void](Get-Shot $hwnd $shotTrustOff)
        $baseX = if ($null -ne $onT) { $onT.x } else { $trust.x }
        $baseY = if ($null -ne $onT) { $onT.y } else { $trust.y }
        $offT = @(Find-Switches $shotTrustOff 4 ([int]($cw - 4)) 120 ([int]($ch - 40))) |
            Where-Object { $_.state -eq $trust.state -and [Math]::Abs($_.x - $baseX) -le 24 -and [Math]::Abs($_.y - $baseY) -le 80 } |
            Select-Object -First 1
        Rec 'filters.trusted_off' ($null -ne $offT) ("back_state=" + $(if ($null -ne $offT) { 'x=' + $offT.x + ' y=' + $offT.y + ' state=' + $offT.state } else { '未找到' }) + " expect_x=" + $baseX + " expect_y=" + $baseY)
    } else {
        Rec 'filters.trusted_on' $false '受信任开关未定位到，无法点击'
        Rec 'filters.trusted_off' $false '受信任开关未定位到，无法点击'
    }
    }

    # ---- 2) 规则页签：打字 + 保存并重载 ----
    $ruleLine = '||tabfunc-test.example^'
    $rulesFile = Join-Path $cfgDir 'rules.txt'
    # 先把页签切回「规则」（循环结束时停在设置页）
    $p = New-Object W+POINT
    $p.X = $tabX[$tabIdx['rules']]; $p.Y = $tabY
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    Click-Checked $p.X $p.Y $hwnd
    Start-Sleep -Milliseconds 700
    $p = New-Object W+POINT
    $p.X = [int]($cw * 0.45); $p.Y = 150
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    Click-Checked $p.X $p.Y $hwnd   # 焦点进编辑器
    Start-Sleep -Milliseconds 400
    [W]::KeyCombo(0x11, $true)          # Ctrl
    [W]::KeyCombo(0x41, $true)          # A
    [W]::KeyCombo(0x41, $false)
    [W]::KeyCombo(0x11, $false)
    Start-Sleep -Milliseconds 200
    [W]::TypeText($ruleLine)
    Start-Sleep -Milliseconds 400
    $shotTyped = Join-Path $Out 'rules-after-typing.png'
    [void](Get-Shot $hwnd $shotTyped)
    # 2026-12-11 对齐原版：规则页没有「保存并重载」「导出到文件」按钮（原版只有「? 帮助」+ 大文本域），
    # 文本域改为 500ms 防抖自动保存（crates/zen-gui/src/ui/rules.rs），保存后自动请求后端热重载。
    # 因此这里不再点任何按钮：打字完成后等自动保存落盘（≥1.6s 覆盖 500ms 防抖 + 写盘）再断言配置。
    Start-Sleep -Milliseconds 1800
    $shotSaved = Join-Path $Out 'rules-after-autosave.png'
    [void](Get-Shot $hwnd $shotSaved)
    # 自动保存写的是 config.json 的 filter.rules（rules.txt 只用于导入导出，界面上已没有导出按钮）。
    $cfgText = if (Test-Path (Join-Path $cfgDir 'config.json')) { Get-Content (Join-Path $cfgDir 'config.json') -Raw -Encoding UTF8 } else { '' }
    Rec 'rules.autosave' ($cfgText -match [regex]::Escape($ruleLine)) ("config_has_rule=" + ($cfgText -match [regex]::Escape($ruleLine)) + " shot=" + $shotSaved)
    # 保存只触发异步热重载（重建规则引擎要装载列表，可能数秒到数十秒）：等后端真正重载完再断言端到端。
    $reloadSw = [System.Diagnostics.Stopwatch]::StartNew()
    $reloadSeen = $false
    while ($reloadSw.Elapsed.TotalSeconds -lt 120) {
        if (Test-Path $logPath) {
            $logWait = Get-Content $logPath -Raw -Encoding UTF8
            if ($logWait -match '规则已重新装载') { $reloadSeen = $true; break }
        }
        Start-Sleep -Milliseconds 500
    }
    Write-Step ("等待热重载完成：" + [int]$reloadSw.Elapsed.TotalSeconds + "s seen=" + $reloadSeen)
    # 端到端：刚加的规则必须真的在运行中的代理上生效（204 = 被拦截）
    # （热重载完成后引擎换新；给几拍余量，失败重试 4 次）
    $code = -1
    $attempt = 0
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        try {
            $resp = Invoke-WebRequest -Uri 'http://tabfunc-test.example/' -Proxy ('http://127.0.0.1:' + $Port) -TimeoutSec 10 -UseBasicParsing -ErrorAction Stop
            $code = [int]$resp.StatusCode
        }
        catch {
            $code = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { -1 }
        }
        if ($code -eq 204) { break }
        Start-Sleep -Milliseconds 2000
    }
    Rec 'rules.e2e_block' ($code -eq 204) ("status=" + $code + " attempts=" + $attempt + " (204=规则命中被拦)")
    # 重载日志（日志走批量 flush，给足一拍再读；最终二进制带后台落盘线程，会更稳）
    Start-Sleep -Milliseconds 1500
    $logNow = if (Test-Path $logPath) { Get-Content $logPath -Raw -Encoding UTF8 } else { '' }
    Rec 'rules.reload_log' ($logNow -match '规则已重新装载') ("match=" + ($logNow -match '规则已重新装载'))

    # ---- 3) 设置页签：开机自启开关（外部可核验：注册表） ----
    # 2026-12-11 对齐原版：控件由「空心复选框」改为 Blueprint 开关（30×16 轨道 + 12px 圆钮），
    # 位于「应用」分区首屏（不再是页底），定位改用 Find-Switches 的轨道色聚类（开=主色蓝、关=浅灰）。
    $sw = $null
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        [void](Ensure-Foreground $hwnd)
        $p = New-Object W+POINT
        $p.X = $tabX[$tabIdx['settings']]; $p.Y = $tabY
        [void][W]::ClientToScreen($hwnd, [ref]$p)
        Click-Checked $p.X $p.Y $hwnd
        Start-Sleep -Milliseconds 900
        if ($attempt -gt 2) {
            # 前两轮不滚（「自动启动」在首屏）；仍找不到才轻滚 4 格重试。
            $p = New-Object W+POINT
            $p.X = [int]($cw / 2); $p.Y = [int]($ch * 0.45)
            [void][W]::ClientToScreen($hwnd, [ref]$p)
            [void][W]::SetCursorPos($p.X, $p.Y)
            for ($n = 0; $n -lt 4; $n++) { [W]::Wheel(-120) }
            Start-Sleep -Milliseconds 600
        }
        $shotSettings = Join-Path $Out ("settings-switch-" + $attempt + ".png")
        [void](Get-Shot $hwnd $shotSettings)
        $sw = @(Find-Switches $shotSettings 4 ([int]($cw - 4)) 90 ([int]($ch - 40))) | Select-Object -First 1
        Write-Step ("设置页尝试 " + $attempt + "：开关=" + $(if ($null -eq $sw) { '未找到' } else { ('x=' + $sw.x + ' y=' + $sw.y + ' state=' + $sw.state) }) + " shot=" + $shotSettings)
        if ($null -ne $sw) { break }
    }
    if ($null -eq $sw) { throw 'settings-autostart-switch-not-found' }
    # 先把开关归零（防上次跑穿留下"开"状态），再验「开→关」，口径仍是"点一下真的写注册表、再点一下真的撤掉"。
    if ($sw.state -eq 'on') {
        $p = New-Object W+POINT; $p.X = $sw.x; $p.Y = $sw.y
        [void][W]::ClientToScreen($hwnd, [ref]$p)
        Click-Checked $p.X $p.Y $hwnd
        Start-Sleep -Milliseconds 1800
        $shot0 = Join-Path $Out 'settings-switch-off0.png'
        [void](Get-Shot $hwnd $shot0)
        $sw = @(Find-Switches $shot0 4 ([int]($cw - 4)) 90 ([int]($ch - 40))) | Select-Object -First 1
        if ($null -eq $sw) { throw 'settings-autostart-switch-lost-after-click' }
    }
    $p = New-Object W+POINT; $p.X = $sw.x; $p.Y = $sw.y
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    Click-Checked $p.X $p.Y $hwnd
    Start-Sleep -Milliseconds 2000
    [void](Get-Shot $hwnd (Join-Path $Out 'settings-autostart-on.png'))
    $on = Get-ItemProperty -Path $RunKey -Name $RunValue -ErrorAction SilentlyContinue
    $onValue = if ($null -ne $on) { $on.$RunValue } else { $null }
    $onOk = ($null -ne $onValue) -and ($onValue -like '*--start --hidden*') -and ($onValue -match 'zen-plus-rs')
    Rec 'settings.autostart_on' $onOk ("value=" + ($onValue -replace '"', '<q>'))
    # 再点一次关闭：开→关状态色翻转，重新定位同一行开关再点，避免点空。
    $shotOnLocate = Join-Path $Out 'settings-autostart-on-locate.png'
    [void](Get-Shot $hwnd $shotOnLocate)
    # 点击后会弹「已启用开机自启」提示（页首 toast 撑高页头，开关整体下移 ≈36px），
    # 因此复定位不限定状态、按"与旧 y 最近"匹配，避免又拍回旧坐标而点空。
    $swAll = @(Find-Switches $shotOnLocate 4 ([int]($cw - 4)) 90 ([int]($ch - 40)))
    $swNear = $swAll | Sort-Object { [Math]::Abs($_.y - $sw.y) } | Select-Object -First 1
    if ($null -ne $swNear) { $sw = $swNear }
    $p = New-Object W+POINT; $p.X = $sw.x; $p.Y = $sw.y
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    Write-Step ("关闭前复定位：x=" + $sw.x + " y=" + $sw.y + " state=" + $sw.state)
    Click-Checked $p.X $p.Y $hwnd
    Start-Sleep -Milliseconds 2200
    $off = Get-ItemProperty -Path $RunKey -Name $RunValue -ErrorAction SilentlyContinue
    $offOk = ($null -eq $off)
    Rec 'settings.autostart_off' $offOk ("value_exists=" + ($null -ne $off))

    # ---- 3.5) 主页：不应再有「查看全部日志」链接（对齐原版主页结构） ----
    # 原版主页只有状态区 + 拦截记录卡片，没有日志入口链接；我们的旧状态条（含该链接）已停用，
    # 日志页仅保留 Ctrl+L 快捷键（需代理运行中），不在此脚本覆盖。这里断言"右半页首无链接色"。
    $p = New-Object W+POINT
    $p.X = $tabX[$tabIdx['home']]; $p.Y = $tabY
    [void][W]::ClientToScreen($hwnd, [ref]$p)
    Click-Checked $p.X $p.Y $hwnd
    Start-Sleep -Milliseconds 800
    $shotHome = Join-Path $Out 'home-before-logs.png'
    [void](Get-Shot $hwnd $shotHome)
    $headY1 = [int]($ch * 0.18)
    $linkRight = Find-LinkBox $shotHome ([int]($cw * 0.45)) $cw 0 $headY1
    Rec 'home.no_logs_entry' ($null -eq $linkRight) ("right_link=" + $(if ($null -eq $linkRight) { '无（与原版一致）' } else { ('x=' + $linkRight.x + ' y=' + $linkRight.y) }) + " shot=" + $shotHome)

    # ---- 4) 进程仍存活 + 日志无 panic ----
    Start-Sleep -Milliseconds 300
    $alive = -not $proc.HasExited
    Rec 'process.alive' $alive ("pid=" + $proc.Id + " exited=" + $proc.HasExited)
    $logText = if (Test-Path $logPath) { Get-Content $logPath -Raw -Encoding UTF8 } else { '' }
    $hasPanic = $logText -match 'panicked at|thread .* panicked|RUST_BACKTRACE'
    Rec 'log.no_panic' (-not $hasPanic) ("log_bytes=" + $logText.Length)
}
catch {
    Rec 'exception' $false ($_.Exception.Message + ' @ ' + $_.InvocationInfo.ScriptLineNumber)
}
finally {
    # 恢复注册表基线（只动我们写入的那个值）
    try {
        if ($null -ne $origin) { [void][W]::SetCursorPos($origin[0], $origin[1]) }
        if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
        if ($baselinePresent) {
            Set-ItemProperty -Path $RunKey -Name $RunValue -Value $baselineValue -ErrorAction SilentlyContinue
        } else {
            Remove-ItemProperty -Path $RunKey -Name $RunValue -ErrorAction SilentlyContinue
        }
        $env:ZEN_PLUS_CONFIG_DIR = $null
        $env:ZEN_PLUS_DATA_DIR = $null
    } catch { }
}

$failed = @($checks | Where-Object { -not $_.ok })
$json = [pscustomobject]@{ tool = 'tab_funcs'; at = (Get-Date).ToString('o'); out = $Out; checks = $checks; passed = $checks.Count - $failed.Count; failed = $failed.Count }
$json | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Out 'tabfunc-result.json') -Encoding UTF8
if ($failed.Count -eq 0 -and $checks.Count -ge 8) {
    Write-Output ("TABFUNC=PASS checks=" + $checks.Count + " out=" + $Out)
    exit 0
}
$reason = ($failed | ForEach-Object { $_.name }) -join ','
Write-Output ("TABFUNC=FAIL failed=" + $failed.Count + "/" + $checks.Count + " names=" + $reason + " out=" + $Out)
exit 1
