# theme=rust-port status=oneoff date=2026-12-11
# 视觉核对（截图路线）：5 页 × 2 主题截图 + 页签/主题入口定位 + 可复跑的采集元数据。
#
# 与 theme_shots.ps1 的区别（为什么另写一支）：
#   - theme_shots 只测亮度/对比度判据，不产出逐角色 RGB，也不拼图；
#   - 本脚本按 docs\VISUAL_ROUTE.md 的验收口径采集 10 张固定客户区截图（450x670），
#     把页签中心/主题单选位置/截图路径写入 capture-report.json，交给 analyze 脚本量色；
#   - 数据目录独立：E:\zen-accept\visual\data\{light,dark}\{cfg,data}，不碰用户真实配置；
#   - 不启动代理（纯界面核对）：不设系统代理、不装证书、不占 1732 端口。
#
# 用法：
#   pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\visual_route_shots.ps1
#   pwsh ... -File scripts\visual_route_shots.ps1 -Binary <仓库>\target\release\zen-plus-rs.exe
# 输出：E:\zen-accept\visual\shots\<theme>-<n>-<page>.png（10 张）
#       E:\zen-accept\visual\work\capture-report.json
#       最后一行 VISUALROUTE_SHOTS=PASS|FAIL；退出码 0/1/2（2=环境问题）
#
# 判据：窗口客户区必须 450x670（DPI 96）；每张图非纯色且能检出页面特征；
#       页签簇数必须=4（当前 IA 4 页签，见 crates\zen-gui\src\app.rs:54-56），否则显式失败。
# 约束：只杀自己启动的 PID；退出优先 --quit（命名事件），超时再按记录的 PID 定点终止。

param(
    [string]$Binary = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe'),
    [string]$Root = 'E:\zen-accept\visual',
    [int]$ReadySeconds = 60,
    [int]$FixedClientW = 450,
    [int]$FixedClientH = 670
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class VRWin {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref POINT p);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
}
'@

function Write-Step([string]$msg) { Write-Host "[visualroute] $msg" }

if (-not (Test-Path $Binary)) { Write-Output "VISUALROUTE_SHOTS=ENV_MISSING 二进制不存在：$Binary"; exit 2 }
$sampleCfg = 'E:\zen-smoke\20261209-021543\cfg\config.json'
$sampleData = 'E:\zen-smoke\20261209-021543\data'
if (-not (Test-Path $sampleCfg)) { Write-Output "VISUALROUTE_SHOTS=ENV_MISSING 样例配置不存在：$sampleCfg"; exit 2 }

$shotsDir = Join-Path $Root 'shots'
$workDir = Join-Path $Root 'work'
New-Item -ItemType Directory -Force $shotsDir, $workDir | Out-Null

function Invoke-Click([IntPtr]$hwnd, [int]$clientX, [int]$clientY) {
    $p = New-Object VRWin+POINT
    $p.X = $clientX; $p.Y = $clientY
    [void][VRWin]::ClientToScreen($hwnd, [ref]$p)
    [void][VRWin]::SetCursorPos($p.X, $p.Y)
    Start-Sleep -Milliseconds 70
    [VRWin]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 40
    [VRWin]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
}

function Invoke-CtrlL([IntPtr]$hwnd) {
    [void](Ensure-Foreground $hwnd)
    Start-Sleep -Milliseconds 150
    [VRWin]::keybd_event(0x11, 0, 0, [UIntPtr]::Zero)       # Ctrl down
    Start-Sleep -Milliseconds 40
    [VRWin]::keybd_event(0x4C, 0, 0, [UIntPtr]::Zero)       # L down
    Start-Sleep -Milliseconds 40
    [VRWin]::keybd_event(0x4C, 0, 2, [UIntPtr]::Zero)       # L up
    Start-Sleep -Milliseconds 40
    [VRWin]::keybd_event(0x11, 0, 2, [UIntPtr]::Zero)       # Ctrl up
}

function Ensure-Foreground([IntPtr]$hwnd) {
    for ($k = 0; $k -lt 5; $k++) {
        [void][VRWin]::SetForegroundWindow($hwnd)
        if ([VRWin]::GetForegroundWindow() -eq $hwnd) { return $true }
        [void][VRWin]::SetWindowPos($hwnd, [IntPtr](-1), 0, 0, 0, 0, 0x0003)
        Start-Sleep -Milliseconds 120
        [void][VRWin]::SetWindowPos($hwnd, [IntPtr](-2), 0, 0, 0, 0, 0x0003)
        Start-Sleep -Milliseconds 220
    }
    return ([VRWin]::GetForegroundWindow() -eq $hwnd)
}

function Save-ClientShot([IntPtr]$hwnd, [string]$path) {
    $cr = New-Object VRWin+RECT
    if (-not [VRWin]::GetClientRect($hwnd, [ref]$cr)) { return $false }
    $w = $cr.Right - $cr.Left; $h = $cr.Bottom - $cr.Top
    if ($w -lt 100 -or $h -lt 100) { return $false }
    $pt = New-Object VRWin+POINT
    $pt.X = 0; $pt.Y = 0
    [void][VRWin]::ClientToScreen($hwnd, [ref]$pt)
    # 鼠标移出客户区：悬停会改控件配色，污染取色。
    [void][VRWin]::SetCursorPos(2, 2)
    Start-Sleep -Milliseconds 80
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($pt.X, $pt.Y, 0, 0, $bmp.Size)
    $g.Dispose()
    $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    return $true
}

function Get-RelLum([int]$r, [int]$g, [int]$b) {
    $f = {
        param([int]$v)
        $s = $v / 255.0
        if ($s -le 0.04045) { return $s / 12.92 }
        return [Math]::Pow((($s + 0.055) / 1.055), 2.4)
    }
    return 0.2126 * (& $f $r) + 0.7152 * (& $f $g) + 0.0722 * (& $f $b)
}

# 同类"墨迹"聚类：页签栏区域扫列，取与该区域众数底色亮度差 >Threshold 的列，按水平间隙聚合。
# 阈值 0.30 的标定沿用 theme_shots.ps1:134-139（选中 pill 与底色亮度差 <0.30 不算墨迹）。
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
        $bgR = [int]($bgKey / 65536); $bgG = [int](($bgKey % 65536) / 256); $bgB = [int]($bgKey % 256)
        $bgL = Get-RelLum $bgR $bgG $bgB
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
        $outList = New-Object System.Collections.Generic.List[object]
        foreach ($c in $list) { $outList.Add($c) }
        return $outList.ToArray()
    }
    finally { $bmp.Dispose() }
}

# 截到的是不是本应用客户区：页底通栏主按钮是 primary 蓝（浅 #2b6ecb），约 450x40，
# 若窗口被遮挡/未画出，这一大片蓝必不出现（标定沿用 theme_shots.ps1:192-211）。
function Test-ShotIsApp {
    param([string]$Path)
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $h = $bmp.Height; $w = $bmp.Width
        $n = 0
        $y0 = [int]($h * 0.80); $y1 = [int]($h - 8)
        for ($y = $y0; $y -lt $y1; $y += 2) {
            for ($x = 4; $x -lt ($w - 4); $x += 2) {
                $c = $bmp.GetPixel($x, $y)
                if ((($c.B - $c.R) -ge 90) -and ($c.B -ge 150) -and ($c.G -ge 60) -and ($c.G -le 160)) { $n++ }
            }
        }
        return ($n -ge 1500)
    }
    finally { $bmp.Dispose() }
}

# 区域内众数颜色：填充色取众数，抗边缘/文字。
function Get-ModeColor {
    param([string]$Path, [int]$X0, [int]$Y0, [int]$X1, [int]$Y1)
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $hist = @{}
        for ($y = $Y0; $y -lt $Y1; $y++) {
            for ($x = $X0; $x -lt $X1; $x++) {
                $c = $bmp.GetPixel($x, $y)
                $k = ($c.R * 65536 + $c.G * 256 + $c.B)
                if ($hist.ContainsKey($k)) { $hist[$k]++ } else { $hist[$k] = 1 }
            }
        }
        $bgKey = ($hist.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1).Key
        return [pscustomobject]@{ R = [int]($bgKey / 65536); G = [int](($bgKey % 65536) / 256); B = [int]($bgKey % 256); pixel = $hist[$bgKey]; total = (($X1-$X0)*($Y1-$Y0)) }
    }
    finally { $bmp.Dispose() }
}

# 区域内"文字行带"聚类：逐行统计与该区域众数底色亮度差 >Threshold 的像素数，
# 连续非空行聚成一行带。用于定位设置页「选择主题」的 3 个 radio 文字行（不依赖固定 y）。
function Find-InkRows {
    param(
        [string]$Path, [int]$X0, [int]$X1, [int]$Y0, [int]$Y1,
        [double]$Threshold = 0.22, [int]$MinInk = 3, [int]$MinGap = 6
    )
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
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
        $rows = New-Object System.Collections.Generic.List[object]
        $start = -1
        for ($y = $Y0; $y -lt $Y1; $y++) {
            $n = 0
            for ($x = $X0; $x -lt $X1; $x++) {
                $c = $bmp.GetPixel($x, $y)
                if ([Math]::Abs((Get-RelLum $c.R $c.G $c.B) - $bgL) -gt $Threshold) { $n++ }
            }
            $ink = ($n -ge $MinInk)
            if ($ink -and $start -lt 0) { $start = $y }
            elseif (-not $ink -and $start -ge 0) {
                if (($y - $start) -ge 2) { $rows.Add([pscustomobject]@{ start = $start; end = ($y - 1); center = [int](($start + $y - 1) / 2) }) }
                $start = -1
            }
        }
        if ($start -ge 0) { $rows.Add([pscustomobject]@{ start = $start; end = ($Y1 - 1); center = [int](($start + $Y1 - 1) / 2) }) }
        # 行带间距 <= MinGap 的合并（同一字行的上下沿）
        $merged = New-Object System.Collections.Generic.List[object]
        foreach ($r in $rows) {
            if ($merged.Count -gt 0 -and ($r.start - $merged[$merged.Count - 1].end) -le $MinGap) {
                $last = $merged[$merged.Count - 1]
                $last.end = $r.end
                $last.center = [int](($last.start + $last.end) / 2)
            } else {
                $merged.Add($r)
            }
        }
        return $merged.ToArray()
    }
    finally { $bmp.Dispose() }
}

# 区域内亮度范围（min/max 相对亮度）：用于核对 radio 选中圆点是否存在（选中=圆圈内实心小圆点）。
function Get-BoxLumRange {
    param([string]$Path, [int]$X0, [int]$X1, [int]$Y0, [int]$Y1)
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $minL = 2.0; $maxL = -1.0
        for ($y = $Y0; $y -lt $Y1; $y++) {
            for ($x = $X0; $x -lt $X1; $x++) {
                $c = $bmp.GetPixel($x, $y)
                $l = Get-RelLum $c.R $c.G $c.B
                if ($l -lt $minL) { $minL = $l }
                if ($l -gt $maxL) { $maxL = $l }
            }
        }
        return @($minL, $maxL)
    }
    finally { $bmp.Dispose() }
}

function Find-ColorBoxCenter {
    param([string]$Path, [int]$R, [int]$G, [int]$B, [int]$Tolerance = 24, [int]$MinX = 0, [int]$MaxX = -1, [int]$Y0 = 0, [int]$Y1 = -1, [int]$MaxPixels = 100000)
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $loX = $bmp.Width; $hiX = -1; $loY = $bmp.Height; $hiY = -1; $n = 0
        if ($MaxX -lt 0 -or $MaxX -gt $bmp.Width) { $MaxX = $bmp.Width }
        if ($Y1 -lt 0 -or $Y1 -gt $bmp.Height) { $Y1 = $bmp.Height }
        for ($y = $Y0; $y -lt $Y1; $y++) {
            for ($x = $MinX; $x -lt $MaxX; $x++) {
                $c = $bmp.GetPixel($x, $y)
                if ([Math]::Abs($c.R - $R) -le $Tolerance -and [Math]::Abs($c.G - $G) -le $Tolerance -and [Math]::Abs($c.B - $B) -le $Tolerance) {
                    $n++
                    if ($x -lt $loX) { $loX = $x }; if ($x -gt $hiX) { $hiX = $x }
                    if ($y -lt $loY) { $loY = $y }; if ($y -gt $hiY) { $hiY = $y }
                }
            }
        }
        if ($n -eq 0 -or $n -gt $MaxPixels) { return $null }
        return [pscustomobject]@{ x = [int](($loX + $hiX) / 2); y = [int](($loY + $hiY) / 2); pixels = $n; left = $loX; top = $loY; right = $hiX; bottom = $hiY; w = ($hiX - $loX + 1); h = ($hiY - $loY + 1) }
    }
    finally { $bmp.Dispose() }
}

$exeSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $Binary).Hash.ToLower()
$exeInfo = Get-Item -LiteralPath $Binary
Write-Step ("binary=" + $Binary + " sha256=" + $exeSha.Substring(0,12) + " mtime=" + $exeInfo.LastWriteTime.ToString('s'))

# 4 个页签（2026-12-11 当前 IA；原版/本移植均无独立"统计"页签，见 app.rs:54-56）。
$tabNames = @('主页', '过滤列表', '规则', '设置')
$tabs = @('home', 'filters', 'rules', 'settings')
$report = New-Object System.Collections.ArrayList
$problems = New-Object System.Collections.ArrayList
$themeProbe = @()

# 规则页需要文本才能验"文字不溢出容器"：只写进截图用配置副本（不是注入 UI 假数据）。
$testRules = @(
    '||doubleclick.net^',
    '||google-analytics.com^',
    '||ads.pubmatic.com^',
    'example.com##.ad-banner',
    'example.com##.ad-sidebar',
    'example.com#@#.ad-banner',
    '||tracker.example.test^$third-party',
    '@@||whitelist.example.test^',
    '/^https:\/\/ads\.example\.test\/.*/',
    '! 注释行：规则页大文本域需要长行以检查换行/溢出',
    '||a-very-long-hostname-for-overflow-check.example.test^'
)

function Set-JsonProp($obj, [string]$name, $value) {
    if ($null -ne $obj.PSObject.Properties[$name]) { $obj.$name = $value }
    else { $obj | Add-Member -NotePropertyName $name -NotePropertyValue $value }
}

function New-Config([string]$cfgDir, [string]$theme) {
    $cfg = Get-Content $sampleCfg -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $cfg.ui) {
        $cfg | Add-Member -NotePropertyName ui -NotePropertyValue ([pscustomobject]@{})
    }
    # 注意：Add-Member -Force 对已存在的 NoteProperty 不会替换（实测写出 "automatic"），必须直接赋值。
    Set-JsonProp $cfg.ui 'theme' $theme
    # 自动检查更新会弹 toast「未配置 update.manifestUrl」并持续 4s，覆盖页面内容、污染截图 → 关掉。
    Set-JsonProp $cfg 'updatePolicy' 'disabled'
    Set-JsonProp $cfg.filter 'rules' $testRules
    Set-JsonProp $cfg.filter 'myRules' $testRules
    $json = $cfg | ConvertTo-Json -Depth 50
    New-Item -ItemType Directory -Force $cfgDir | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $cfgDir 'config.json'), $json, (New-Object System.Text.UTF8Encoding($false)))
}

$themeIdx = 0
foreach ($theme in @('light', 'dark')) {
    $themeIdx++
    $dir = Join-Path $Root ("data\" + $theme)
    $cfgDir = Join-Path $dir 'cfg'
    $dataDir = Join-Path $dir 'data'
    New-Item -ItemType Directory -Force $cfgDir, $dataDir | Out-Null
    New-Config $cfgDir $theme
    if (-not (Test-Path (Join-Path $dataDir 'filters'))) {
        Copy-Item (Join-Path $sampleData '*') $dataDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    $env:ZEN_PLUS_CONFIG_DIR = $cfgDir
    $env:ZEN_PLUS_DATA_DIR = $dataDir
    $proc = $null
    try {
        $proc = Start-Process -FilePath $Binary -PassThru `
            -RedirectStandardOutput (Join-Path $workDir ("gui-" + $theme + ".out.log")) `
            -RedirectStandardError (Join-Path $workDir ("gui-" + $theme + ".err.log"))
        Write-Step ("launch theme=" + $theme + " pid=" + $proc.Id)
        $hwnd = [IntPtr]::Zero
        $deadline = (Get-Date).AddSeconds($ReadySeconds)
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 400
            if ($proc.HasExited) { break }
            $proc.Refresh()
            $h = $proc.MainWindowHandle
            if ($h -ne [IntPtr]::Zero -and $proc.MainWindowTitle -like '*Zen*') { $hwnd = $h; break }
        }
        if ($hwnd -eq [IntPtr]::Zero) { throw ("窗口未出现（" + $theme + "；退出码=" + $proc.ExitCode + "）") }

        # 固定客户区 450x670（与 PALETTE_MEASURED / theme_shots 标定一致；DPI=96）。
        $wr = New-Object VRWin+RECT; $cr0 = New-Object VRWin+RECT
        [void][VRWin]::GetWindowRect($hwnd, [ref]$wr)
        [void][VRWin]::GetClientRect($hwnd, [ref]$cr0)
        $chromeW = ($wr.Right - $wr.Left) - ($cr0.Right - $cr0.Left)
        $chromeH = ($wr.Bottom - $wr.Top) - ($cr0.Bottom - $cr0.Top)
        [void][VRWin]::SetWindowPos($hwnd, [IntPtr]::Zero, 80, 80, (450 + $chromeW), (670 + $chromeH), 0x0004)
        Start-Sleep -Milliseconds 600
        [void](Ensure-Foreground $hwnd)
        Start-Sleep -Milliseconds 900

        $cr = New-Object VRWin+RECT
        [void][VRWin]::GetClientRect($hwnd, [ref]$cr)
        $cw = $cr.Right - $cr.Left; $ch = $cr.Bottom - $cr.Top
        Write-Step ("client=" + $cw + "x" + $ch + " hwnd=" + $hwnd)
        if ($cw -ne $FixedClientW -or $ch -ne $FixedClientH) {
            throw ("客户区尺寸=" + $cw + "x" + $ch + "，期望 " + $FixedClientW + "x" + $FixedClientH + "（DPI 非 96 或系统缩放异常）")
        }

        # ---------- 页签自动定位（顶部页签栏：客户区 y≈33..60） ----------
        # 标定来源 theme_shots.ps1（2026-12-11 页签从底部移到顶部的那次改动）。
        $bandY0 = 30; $bandY1 = 64
        $probe = Join-Path $workDir ("probe-" + $theme + ".png")
        $clusters = @(); $boundsDesc = ''
        for ($try = 1; $try -le 6; $try++) {
            [void](Ensure-Foreground $hwnd)
            Start-Sleep -Milliseconds 300
            if (-not (Save-ClientShot $hwnd $probe)) { Start-Sleep -Milliseconds 600; continue }
            if (-not (Test-ShotIsApp $probe)) {
                Write-Step ("  probe 重试 " + $try + "：截图不含页底主按钮蓝（窗口不在前台/被遮挡）")
                Start-Sleep -Milliseconds 800
                continue
            }
            $clusters = @(Find-InkClusters -Path $probe -Y0 $bandY0 -Y1 $bandY1 -Threshold 0.30 -MinGap 14)
            $boundsDesc = (($clusters | ForEach-Object { "[" + $_.start + ".." + $_.end + "]" }) -join ' ')
            if ($clusters.Count -eq $tabNames.Count) { break }
            Write-Step ("  定位重试 " + $try + "：簇=" + $clusters.Count + "（" + $boundsDesc + "）")
            Start-Sleep -Milliseconds 600
        }
        if ($clusters.Count -ne $tabNames.Count) {
            throw ("页签自动定位失败（" + $theme + "）：期望 " + $tabNames.Count + " 簇，实际 " + $clusters.Count + "；簇边界=" + $boundsDesc)
        }
        $tabX = @($clusters | ForEach-Object { [int]$_.center })
        $tabY = [int](($bandY0 + $bandY1) / 2)
        Write-Step ("  页签 n=" + $clusters.Count + " 中心x=" + ($tabX -join ',') + " y=" + $tabY + " 边界=" + $boundsDesc)

        $expectedPill = if ($theme -eq 'light') { @(0xd7, 0xda, 0xdd) } else { @(0x47, 0x4f, 0x5c) }
        for ($i = 0; $i -lt $tabs.Count; $i++) {
            Invoke-Click $hwnd $tabX[$i] $tabY
            Start-Sleep -Milliseconds 850
            $shot = Join-Path $shotsDir ("{0}-{1}-{2}.png" -f $theme, ($i + 1), $tabs[$i])
            $okShot = $false
            for ($try = 1; $try -le 4; $try++) {
                [void](Ensure-Foreground $hwnd)
                Start-Sleep -Milliseconds 250
                if (-not (Save-ClientShot $hwnd $shot)) { Start-Sleep -Milliseconds 600; continue }
                if (-not (Test-ShotIsApp $shot)) { Start-Sleep -Milliseconds 700; continue }
                $pill = Get-ModeColor -Path $shot -X0 ([Math]::Max(0, $tabX[$i] - 26)) -Y0 ($tabY - 12) -X1 ([Math]::Min($cw - 1, $tabX[$i] + 26)) -Y1 ($tabY + 12)
                if ([Math]::Abs($pill.R - $expectedPill[0]) -le 12 -and [Math]::Abs($pill.G - $expectedPill[1]) -le 12 -and [Math]::Abs($pill.B - $expectedPill[2]) -le 12) { $okShot = $true; break }
                Write-Step ("  " + $theme + "/" + $tabs[$i] + " 第 " + $try + " 次：选中页签色=" + $pill.R + "," + $pill.G + "," + $pill.B + "，不符合，重试")
                Start-Sleep -Milliseconds 600
            }
            if (-not $okShot) { throw ("页签截图未验证通过：" + $theme + "/" + $tabs[$i]) }
            [void]$report.Add([pscustomobject]@{
                theme = $theme; index = $i + 1; tab = $tabs[$i]; label = $tabNames[$i];
                path = $shot; tab_x = $tabX[$i]; tab_y = $tabY;
                client_w = $cw; client_h = $ch; hwnd = $hwnd.ToString(); pid = $proc.Id;
                captured_at = (Get-Date).ToString('s')
            })
            Write-Step ("  shot " + $tabs[$i] + " -> " + $shot)
        }

        # ---------- 第 5 页：主页二级「运行日志 / 请求日志（全部）」页（Ctrl+L） ----------
        Invoke-Click $hwnd $tabX[0] $tabY
        Start-Sleep -Milliseconds 600
        $logShot = Join-Path $shotsDir ("{0}-5-home-logs.png" -f $theme)
        $okLogs = $false
        for ($try = 1; $try -le 4; $try++) {
            Invoke-CtrlL $hwnd
            Start-Sleep -Milliseconds 900
            [void](Ensure-Foreground $hwnd)
            if (-not (Save-ClientShot $hwnd $logShot)) { Start-Sleep -Milliseconds 600; continue }
            if (-not (Test-ShotIsApp $logShot)) { Start-Sleep -Milliseconds 700; continue }
            # 日志页左上角「← 返回主页」链接色：浅 #215db0 / 深 #8abbff（唯一，出现在 x<220,y<140）。
            $linkR = if ($theme -eq 'light') { 0x21 } else { 0x8a }
            $linkG = if ($theme -eq 'light') { 0x5d } else { 0xbb }
            $linkB = if ($theme -eq 'light') { 0xb0 } else { 0xff }
            $link = Find-ColorBoxCenter -Path $logShot -R $linkR -G $linkG -B $linkB -Tolerance 30 -MinX 0 -MaxX 220 -Y0 20 -Y1 140 -MaxPixels 4000
            if ($link -ne $null -and $link.pixels -ge 15) { $okLogs = $true; break }
            Write-Step ("  日志页第 " + $try + " 次未检出返回链接色，重试（Ctrl+L 再来一次）")
            Invoke-CtrlL $hwnd
        }
        if (-not $okLogs) { throw ("第 5 页（主页-日志）未验证通过：" + $theme) }
        $report.Add([pscustomobject]@{
            theme = $theme; index = 5; tab = 'home-logs'; label = '主页-日志';
            path = $logShot; tab_x = -1; tab_y = -1;
            client_w = $cw; client_h = $ch; hwnd = $hwnd.ToString(); pid = $proc.Id;
            captured_at = (Get-Date).ToString('s')
        })
        Write-Step ("  shot home-logs -> " + $logShot)

        # ---------- 主题切换入口探测（设置页「选择主题」三 radio：跟随系统主题/浅色/深色） ----------
        # 2026-12-11 实测：选中 radio 的圆点是「实心文字色」（浅 #1c2127 / 深 #ffffff），不是 selection_bg #2d72d2，
        # 所以不用颜色找圆点，改用「文字行带」定位 3 行选项；点第 1/2/3 行文字（egui radio 整行可点），
        # 用应用卡片底色变化（#ffffff ↔ #252a31）验证切换真的生效。
        $probeNote = 'not_attempted'
        $dotX = -1; $dotY = -1
        $setShot = Join-Path $workDir ("settings-for-theme-probe-" + $theme + ".png")
        try {
            Invoke-Click $hwnd $tabX[3] $tabY
            Start-Sleep -Milliseconds 900
            [void](Ensure-Foreground $hwnd)
            [void](Save-ClientShot $hwnd $setShot)
            # Y 范围从 395 起：370..387 那一带是「选择主题」标签，之前把标签算成第 1 行，
            # 结果点的是「浅色」（浅色主题下本就是选中项）→ switched=False（2026-12-11 12:38 实测）。
            $rows = @(Find-InkRows -Path $setShot -X0 48 -X1 140 -Y0 395 -Y1 520 -Threshold 0.22 -MinInk 3 -MinGap 6)
            $rowDesc = (($rows | ForEach-Object { "[" + $_.start + ".." + $_.end + "]" }) -join ' ')
            if ($rows.Count -ge 3) {
                # 先核对"当前选中项"：RadioButton 选中＝圆圈内实心小圆点，颜色=文字色（浅 #1c2127 / 深 #ffffff）。
                # 浅色主题应选第 2 行「浅色」、深色主题应选第 3 行「深色」；不符说明配置未生效，采集结果不可信。
                $selRow = if ($theme -eq 'light') { 1 } else { 2 }
                $selCy = [int]$rows[$selRow].center
                $lums = Get-BoxLumRange -Path $setShot -X0 24 -X1 37 -Y0 ($selCy - 6) -Y1 ($selCy + 6)
                $dotOk = if ($theme -eq 'light') { $lums[0] -lt 0.12 } else { $lums[1] -gt 0.85 }
                $rowIdx = if ($theme -eq 'light') { 2 } else { 1 }   # 0基：浅色轮→点第3行「深色」；深色轮→点第2行「浅色」
                $targetY = [int]$rows[$rowIdx].center
                # 点 radio 圆圈本体（x≈27..33）：egui RadioButton 的可点区域=圆圈+文字，x=84 落在文字右侧空白处，
                # 2026-12-11 12:38 实测两轮均 switched=False（点不中），故改为点圆圈。
                $targetX = 28
                Invoke-Click $hwnd $targetX $targetY
                Start-Sleep -Milliseconds 1300
                [void](Ensure-Foreground $hwnd)
                $after = Join-Path $workDir ("settings-after-theme-click-" + $theme + ".png")
                [void](Save-ClientShot $hwnd $after)
                $cardBg = Get-ModeColor -Path $after -X0 300 -Y0 140 -X1 380 -Y1 160
                # 卡片正文不填底色（ui\mod.rs:190-193）：切换后该区应等于另一主题的 page_bg。
                $want = if ($theme -eq 'light') { @(0x2f, 0x34, 0x3c) } else { @(0xf5, 0xf8, 0xfa) }
                $switched = ([Math]::Abs($cardBg.R - $want[0]) -le 6 -and [Math]::Abs($cardBg.G - $want[1]) -le 6 -and [Math]::Abs($cardBg.B - $want[2]) -le 6)
                $probeNote = ("rows={0}({1}) selected_dot={2} clicked=({3},{4}) card_bg={5},{6},{7} switched={8}" -f $rows.Count, $rowDesc, $dotOk, $targetX, $targetY, $cardBg.R, $cardBg.G, $cardBg.B, $switched)
                if (-not $switched) { $probeNote += " WARN:主题入口点击未生效" }
                if (-not $dotOk) { $probeNote += " WARN:主题单选选中态与配置不一致" }
            } else {
                $probeNote = ("theme_rows_not_found rows=" + $rows.Count + "(" + $rowDesc + ")")
            }
        }
        catch {
            $probeNote = ("probe_error: " + $_.Exception.Message)
        }
        $themeProbe += [pscustomobject]@{ theme = $theme; dot_x = $dotX; dot_y = $dotY; note = $probeNote; shot = $setShot }

        # ---------- 退出：--quit（同一数据目录命名事件），不足 10s 再按记录 PID 定点终止 ----------
        $quitLog = Join-Path $workDir ("quit-" + $theme + ".log")
        $quitProc = Start-Process -FilePath $Binary -ArgumentList @('--quit') -PassThru -Wait `
            -RedirectStandardOutput $quitLog -RedirectStandardError (Join-Path $workDir ("quit-" + $theme + ".err"))
        Write-Step ("--quit exit=" + $quitProc.ExitCode + " stdout=" + ((Get-Content $quitLog -Raw -Encoding UTF8) + '').Trim())
        $proc.Refresh()
        if (-not $proc.HasExited) {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            while (-not $proc.HasExited -and $sw.Elapsed.TotalSeconds -lt 10) { Start-Sleep -Milliseconds 300; $proc.Refresh() }
            if (-not $proc.HasExited) {
                Write-Step ("--quit 后 10s 未退出，按 PID 定点终止 pid=" + $proc.Id)
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            }
        }
        Start-Sleep -Milliseconds 500
        if (-not $proc.HasExited) { throw ("进程未退出 pid=" + $proc.Id) }
        Write-Step ("exit pid=" + $proc.Id + " code=" + $proc.ExitCode)
    }
    catch {
        [void]$problems.Add($_.Exception.Message)
        Write-Step ("ERROR theme=" + $theme + " : " + $_.Exception.Message)
    }
    finally {
        if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
        Remove-Item Env:ZEN_PLUS_CONFIG_DIR -ErrorAction SilentlyContinue
        Remove-Item Env:ZEN_PLUS_DATA_DIR -ErrorAction SilentlyContinue
    }
}

$summary = [pscustomobject]@{
    generated_at = (Get-Date).ToString('s')
    binary = $Binary
    binary_sha256 = $exeSha
    binary_mtime = $exeInfo.LastWriteTime.ToString('s')
    ia_note = '当前 IA 为 4 个页签（主页/过滤列表/规则/设置）；第 5 张是主页二级「运行日志/请求日志」页（Ctrl+L），任务书所列「统计」页签实测不存在'
    tab_names = $tabNames
    shots = $report
    theme_probe = $themeProbe
    problems = $problems
}
$jsonPath = Join-Path $workDir 'capture-report.json'
$summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
Write-Step ("report -> " + $jsonPath)

if ($problems.Count -gt 0 -or $report.Count -ne 10) {
    Write-Output ("VISUALROUTE_SHOTS=FAIL shots=" + $report.Count + " problems=" + $problems.Count)
    if ($problems.Count -gt 0) { $problems | ForEach-Object { Write-Output ("  - " + $_) } }
    exit 1
}
Write-Output ("VISUALROUTE_SHOTS=PASS shots=" + $report.Count)
exit 0
