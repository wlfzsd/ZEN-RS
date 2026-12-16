# theme=rust-port status=active date=2026-12-09
# 明/暗两套主题 × 5 个页面（4 个页签 + 主页内的二级「日志」页）的截图 + 客观亮度/对比度测量。
#
# 为什么要单独一支：tabs_verify.ps1 的页签识别假设"选中页签是暗底上的蓝块"，
# 浅色主题下整页都亮、列投影连成一片，它不适用；本脚本只做"切主题 → 点页签 → 截图 → 量像素"，
# 不做 tabs_verify 的结构断言。
#
# 2026-12-09 IA 改动：原版只有 4 个页签（主页/过滤列表/规则/设置），本移植随之删掉独立「日志」页签，
# 运行日志与请求日志降为主页内的二级入口（主页右上「查看全部日志」链接，快捷键 Ctrl+L）。
# 因此本脚本的页签**不再用固定坐标**（旧的 x=42/100/139/222/262 已随 5→4 页签失效），改为
#   ① 扫页签栏一行像素 → 按间隙聚类 → 取每簇中心点击；簇数必须 = 页签名数（本文件 $tabs 前 4 项），
#      否则脚本失败并打印找到的簇边界（定位失败必须显式失败，不许"点空处"继续截图）；
#   ② 第 5 张（日志页）先点回主页，再点按链接色（浅 #215db0 / 深 #8abbff）像素框中心定位到的
#      「查看全部日志」链接——链接色在主页上唯一，所以按颜色定位不会点错。
#
# 用法：
#   pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\theme_shots.ps1
#   pwsh ... -File scripts\theme_shots.ps1 -Binary <仓库>\target\release\zen-plus-rs.exe
# 输出：E:\zen-smoke\theme-<ts>\<theme>-<n>-<tab>.png、theme-report.json、theme-report.md
#      最后一行 THEMESHOTS=PASS|FAIL；退出码 0/1/2（2=环境问题）。
#
# 判据（2026-12-09 二次修订，lead 口径：验"像不像原版"，不验"够不够黑"）：
#   1) 底色对齐原版：固定矩形均值 bg_rect（client 比例 x 80%..95.5%、y 76.1%..82.1%，
#      实测 10 张该矩形均为空白底色）与 Go 原版渲染色 L_go 比，要求 |bg_rect - L_go| <= 0.004，
#      亮/暗各自对各自原版值，逐页判定（5 页各自达标，不用平均掩盖单页）。
#      L_go 取值：亮 #f5f8fa、暗 rgb(47,52,60)，出处 zen-desktop/frontend/src/App.css:4 与 :11；
#      亮度用本脚本同一个 Get-RelLum 算法折算（L_go 亮≈0.9345、暗≈0.0339）。
#   2) 正文对比度：>= 4.5（WCAG）。取页面出现次数最多的非底色文字色做"文字色 vs 底色"配对计算，
#      不用 p01/p99 分位（分位会把抗锯齿混合像素当正文；旧值 4.45 即此口径产物）。
#   整图 meanL、旧 bg_mean、旧分位对比度仍输出作参考，不参与 PASS/FAIL。
#   3) 启停条几何（P4，2026-12-13 判据修正）：断言对象＝**填充块** top=623 h=38 left=9 right=440 gap=9
#      （Go 原版 17 张截图逐行逐列取色基线）。外圈（Blueprint 1px 边框 622/40/8/441/8）仍在同一行
#      输出作证据、不参与判定。旧实现按"蓝色判色"直接取 bbox，会把 1px 描边一起圈进来 ⇒ 量到的
#      恒是外圈、与填充断言恒定差 1px（docs/ACCEPT_20261213.md §4.2a 的 8/8 MISMATCH 即此）。
#   4) 正文色采样域：y∈[40, 启停条**外框**顶边)，并从正文色直方图剔除"启停条带内出现过的颜色"
#      （装饰色白名单）——1px 描边 #417fd7 与正文同域过 3:1 阈，曾把深色主页误判成 3.13:1。
#   5) -MeasureOnlyDir：不启 GUI、只对归档 PNG 重算上述判据（判据回归＋负样本验证入口）。
# 注意：运行时窗口必须在前台/未被遮挡（CopyFromScreen 截屏）；被别的窗口盖住时截图会失败重试。
# 约束：只写临时数据目录（ZEN_PLUS_*），不动用户真实配置；结束时只杀自己起的 PID。

param(
    [string]$Binary = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe'),
    [string]$OutRoot = 'E:\zen-smoke',
    [string]$SampleCfg = 'E:\zen-smoke\20261209-021543\cfg\config.json',
    [string]$SampleData = 'E:\zen-smoke\20261209-021543\data',
    [int]$BasePort = 17990,
    [int]$ReadySeconds = 60,
    # 2026-12-12 视角收尾（ui-fix-05b）：客户端高度放大到 TallH 再补一张「设置页整卡」取证图。
    # 为什么需要：本机实测滚轮档（-3b-settings-upstream-4/8/12）三张图内容完全相同，
    # 只有 x=430..438 的浮动滚动条像素有差 ⇒ 设置页外层 ScrollArea 在本脚本的滚轮注入下没有实际滚动，
    # 「代理端口 / PAC」两行始终落在 670 视口之外，拿不到它们的 rect。换成"把窗口加高到整卡可见"取证。
    # 依据: scripts/theme_shots.ps1:719-734（滚轮切片段）
    # 移除条件：滚轮注入能稳定让设置页滚动（切片三张内容不同）后，本参数即可删除。
    # 0 = 关闭（默认，行为与既有验收完全一致，不改变任何判定）。
    [int]$TallH = 0,
    [switch]$WithTraffic,
    # 2026-12-13：只测量模式（不启动 GUI／不截屏／不点鼠标）——对归档截图重算启停条与正文色判据。
    # 用途：①判据回归（同一批 PNG 上改前/改后逐张对账）②负样本验证（故意错位的图必须 FAIL）。
    # 输出与全跑同形的 `THEMESHOTS_STOPBAR=` 行；退出码 0/1（2=环境问题）。
    [string]$MeasureOnlyDir = ''
)

$ErrorActionPreference = 'Stop'

function Write-Step([string]$msg) { Write-Host "[themeshots] $msg" }

if (-not (Test-Path $Binary)) { Write-Output "THEMESHOTS=ENV_MISSING 二进制不存在：$Binary"; exit 2 }
if (-not (Test-Path $SampleCfg)) { Write-Output "THEMESHOTS=ENV_MISSING 样例配置不存在：$SampleCfg"; exit 2 }

Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class TSWin {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref POINT p);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
}
'@

function Invoke-Click([IntPtr]$hwnd, [int]$clientX, [int]$clientY) {
    $p = New-Object TSWin+POINT
    $p.X = $clientX; $p.Y = $clientY
    [void][TSWin]::ClientToScreen($hwnd, [ref]$p)
    [void][TSWin]::SetCursorPos($p.X, $p.Y)
    Start-Sleep -Milliseconds 60
    [TSWin]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)   # left down
    Start-Sleep -Milliseconds 40
    [TSWin]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)   # left up
}

# 把窗口强制带到前台（SetForegroundWindow 会被前台锁拒绝：实测 2026-12-09 首轮 probe 截到了
# 资源管理器/别的窗口，页签聚类只找到 3 个乱簇）。标准做法：先 TOPMOST 再 NOTOPMOST 抢一次前台。
function Ensure-Foreground([IntPtr]$hwnd) {
    for ($k = 0; $k -lt 5; $k++) {
        [void][TSWin]::SetForegroundWindow($hwnd)
        if ([TSWin]::GetForegroundWindow() -eq $hwnd) { return $true }
        [void][TSWin]::SetWindowPos($hwnd, [IntPtr](-1), 0, 0, 0, 0, 0x0003)  # HWND_TOPMOST | NOSIZE | NOMOVE
        Start-Sleep -Milliseconds 120
        [void][TSWin]::SetWindowPos($hwnd, [IntPtr](-2), 0, 0, 0, 0, 0x0003)  # HWND_NOTOPMOST
        Start-Sleep -Milliseconds 250
    }
    return ([TSWin]::GetForegroundWindow() -eq $hwnd)
}

function Save-ClientShot([IntPtr]$hwnd, [string]$path) {
    $cr = New-Object TSWin+RECT
    if (-not [TSWin]::GetClientRect($hwnd, [ref]$cr)) { return $false }
    $w = $cr.Right - $cr.Left
    $h = $cr.Bottom - $cr.Top
    if ($w -lt 100 -or $h -lt 100) { return $false }
    $pt = New-Object TSWin+POINT
    $pt.X = 0; $pt.Y = 0
    [void][TSWin]::ClientToScreen($hwnd, [ref]$pt)
    if ($pt.X -lt -1000 -or $pt.Y -lt -1000) { return $false }
    # 截图前把鼠标指针移出窗口（左上角屏幕坐标 2,2，落不到客户区按钮上）：悬停会改控件配色
    # （主按钮 hover = primary×1.12 = #307be3，与浅底对比 3.89 < 4.5），会污染"正文色"启发式
    # → 浅色主页被误判 FAIL（实测 2026-12-10 00:24 一轮：光鼠标停在按钮上就 3.89）。
    # 只消除环境变量，不改任何判据。
    [void][TSWin]::SetCursorPos(2, 2)
    Start-Sleep -Milliseconds 80
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($pt.X, $pt.Y, 0, 0, $bmp.Size)
    $g.Dispose()
    $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    return $true
}

# WCAG 相对亮度：sRGB → 线性。
function Get-RelLum([int]$r, [int]$g, [int]$b) {
    $f = {
        param([int]$v)
        $s = $v / 255.0
        if ($s -le 0.04045) { return $s / 12.92 }
        return [Math]::Pow((($s + 0.055) / 1.055), 2.4)
    }
    return 0.2126 * (& $f $r) + 0.7152 * (& $f $g) + 0.0722 * (& $f $b)
}

# 采样矩形的亮度统计（2026-12-13）：返回均值/中位数/离群占比（离群＝|L−median|>0.02）。
# 用途：底色矩形必须落在**空白底色**上；"按卡片 bbox 推导"的留白带一旦压到滚动条/卡片边缘，
# 均值会被拉低（实测浅色设置页 0.894 < 原版 0.9345）⇒ 用离群占比与均值-中位数差做自检，不合格就回退。
function Measure-RectLum($Bmp, [int]$X0, [int]$Y0, [int]$X1, [int]$Y1) {
    $vals = New-Object System.Collections.Generic.List[double]
    for ($ry = $Y0; $ry -lt $Y1; $ry++) {
        for ($rx = $X0; $rx -lt $X1; $rx++) {
            $c = $Bmp.GetPixel($rx, $ry)
            [void]$vals.Add((Get-RelLum $c.R $c.G $c.B))
        }
    }
    if ($vals.Count -eq 0) { return $null }
    $arr = $vals.ToArray()
    [Array]::Sort($arr)
    $sum = 0.0
    foreach ($v in $arr) { $sum += $v }
    $med = $arr[[int]($arr.Length / 2)]
    $out = 0
    foreach ($v in $arr) { if ([Math]::Abs($v - $med) -gt 0.02) { $out++ } }
    return [pscustomobject]@{ mean = ($sum / $arr.Length); median = $med; n = $arr.Length; outlier_frac = ($out / $arr.Length) }
}

# 扫描指定矩形内的"墨迹"（与区域底色亮度差 > Threshold 的像素），按水平间隙聚类，
# 返回每簇的 start/end/center（client 像素坐标）。用于页签自动定位。
#
# 判据来源（2026-12-09 实测）：
#   - 页签底＝页面底色（深 #2f343c L≈0.0339 / 浅 #f5f8fa L≈0.9345），选中页签的 pill
#     （深 #474f5c L≈0.0799 / 浅 #d7dadd L≈0.6981）与底色的亮度差 = 0.046 / 0.236，
#     都 < 0.30 阈值 ⇒ pill 不算墨迹（否则整槽 102px 会被当成一簇，四槽会连成一簇）；
#   - 文字/图标与底色差 = 0.55..0.97 ⇒ 必被检出；
#   - 页签内容（图标 11 + 间隙 3 + 文字）之间 3px 间隙 < MinGap，合并成一簇；
#     相邻页签内容间隙 ≥ 24px > MinGap，切成不同簇。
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
        # 区域底色＝出现次数最多的颜色（页签栏绝大部分是未选中区底色）。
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

# 截到的是不是本应用客户区：页底通栏主按钮是 `pal.primary`（#2b6ecb）约 450x40 的大片蓝，
# 用它做"窗口在前台且画出内容"的自检（被别的窗口盖住时这一大片蓝必不出现）。
function Test-ShotIsApp {
    param([string]$Path)
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $h = $bmp.Height; $w = $bmp.Width
        $n = 0
        $y0 = [int]($h * 0.84); $y1 = [int]($h * 0.97)
        for ($y = $y0; $y -lt $y1; $y += 2) {
            for ($x = 4; $x -lt ($w - 4); $x += 2) {
                $c = $bmp.GetPixel($x, $y)
                # 主按钮蓝：B-R ≥ 100 且 B ≥ 150 且 G 在 60..150（亮 #2b6ecb、暗同色/edge #417fd7 都在带内）
                if ((($c.B - $c.R) -ge 100) -and ($c.B -ge 150) -and ($c.G -ge 60) -and ($c.G -le 150)) { $n++ }
            }
        }
        return ($n -ge 2000)
    }
    finally { $bmp.Dispose() }
}

# 按颜色找像素框中心（用于主页右上「查看全部日志」链接：该链接色在主页上唯一）。
function Find-ColorBoxCenter {
    param(
        [string]$Path, [int]$R, [int]$G, [int]$B,
        [int]$Tolerance = 24,
        [int]$MinX = 0, [int]$MaxX = -1,
        [int]$Y0 = 0, [int]$Y1 = -1
    )
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        # 注意：PowerShell 变量名大小写不敏感，局部量不能叫 $minX/$MinX（会覆盖参数 $MinX）。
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
        if ($n -eq 0) { return $null }
        return [pscustomobject]@{ x = [int](($loX + $hiX) / 2); y = [int](($loY + $hiY) / 2); pixels = $n; left = $loX; top = $loY; right = $hiX; bottom = $hiY }
    }
    finally { $bmp.Dispose() }
}

# Go 原版渲染色（真源：zen-desktop/frontend/src/App.css；:4 亮 #f5f8fa、:11 暗 rgb(47,52,60)；
# 文字色 :5 亮 #000、:12 暗 #fff）。用同一个 Get-RelLum 折算，供"对齐原版"判据使用。
$script:LGoLight = Get-RelLum 245 248 250
$script:LGoDark = Get-RelLum 47 52 60
$script:LGoTextLight = Get-RelLum 0 0 0
$script:LGoTextDark = Get-RelLum 255 255 255
$script:BgTolerance = 0.004

function Measure-Shot([string]$path, [string]$BgcProfile = 'default') {
    $bmp = New-Object System.Drawing.Bitmap($path)
    try {
        $lums = New-Object System.Collections.Generic.List[double]
        $hist = @{}
        $step = 3
        # 正文色采样排除右下角 toast 浮层区域：toast 是瞬态覆盖层（底色/描边/文字随语义色变化），
        # 混进直方图会把"描边/底色"当成正文色（2026-12-09 实测：浅色 status/filters 页被采到
        # toast 描边 #238551 得 4.33:1，而页面正文实际是 #1d3524/12.41:1）。矩形按 client 比例：
        # x≥22%、y≥78%（toast 锚定右下，max 宽 320px、底边离底栏约 40px）。
        $toastX0 = [int]($bmp.Width * 0.22)
        $toastY0 = [int]($bmp.Height * 0.78)
        # 正文色采样排除底部启停条区（含 1px 边框）。原因：按钮带含 1px 边框色（亮 #3466ab / 暗 #417fd7），
        # 亮度与正文差得远，会被下面的"正文色"启发式（对比 3..21、出现次数最多的非底色）误采成正文——
        # 2026-12-12 实测：深色主页因此判 3.13:1，而 3.13:1 恰好等于 contrast(#417fd7, 底色 #2f343c)；
        # Go 原版同位置同为 #417fd7、同底色 ⇒ 同一条启发式跑 Go 原图也是 3.13:1，故判测量域有误。
        # 修法＝把扫描域上界压到按钮外框顶边之上（只改扫描域，不动 4.5:1 阈值）。
        $yBandTop = 40
        $yBandEnd = $bmp.Height - 40
        $sbBand = Get-StopBar $path
        # 2026-12-13：上界改用**外框**顶边（Get-StopBar 的 top 现为填充顶边 623，外框是 622），并加
        # "装饰色白名单"：启停条带内出现过的颜色一律不进正文色直方图。双保险——上界压住常态，白名单
        # 兜住"启停条未被检出／位置变动／半绘制帧"时漏进采样域的那批装饰色（只取外框行带，不含条下留白，
        # 否则会把页面底色列进白名单、破坏 bg_color 众数）。
        $decor = @{}
        if ($null -ne $sbBand) {
            $sbTop = [int]$sbBand.outer_top
            if ($sbTop -gt $yBandTop -and $sbTop -lt $yBandEnd) { $yBandEnd = $sbTop }
            $sbBottom = $sbTop + [int]$sbBand.outer_height - 1
            if ($sbBottom -ge $bmp.Height) { $sbBottom = $bmp.Height - 1 }
            $bandHist = @{}
            for ($dy = $sbTop; $dy -le $sbBottom; $dy++) {
                for ($dx = 0; $dx -lt $bmp.Width; $dx++) {
                    $dc = $bmp.GetPixel($dx, $dy)
                    $dk = ($dc.R * 65536 + $dc.G * 256 + $dc.B)
                    if ($bandHist.ContainsKey($dk)) { $bandHist[$dk]++ } else { $bandHist[$dk] = 1 }
                }
            }
            # 只把"结构性条带色"（占条带面积 ≥2%）列为装饰色：实测填充 #2b6ecb≈90%、1px 描边≈5.2%；
            # 按钮文字（近白，约 1.2%）不列——否则会把真正的正文色（暗主题 #ffffff）一并排掉，
            # 判据退化成量次要文字（实测暗 filters 从 12.52:1 掉到 5.92:1，虽仍过线但判别力变弱）。
            $bandArea = [int]($bmp.Width * ($sbBottom - $sbTop + 1))
            $decorMin = [int]($bandArea * 0.02)
            if ($decorMin -lt 4) { $decorMin = 4 }
            foreach ($kv in $bandHist.GetEnumerator()) { if ($kv.Value -ge $decorMin) { $decor[$kv.Key] = 1 } }
        }
        for ($y = $yBandTop; $y -lt $yBandEnd; $y += $step) {
            for ($x = 4; $x -lt ($bmp.Width - 4); $x += $step) {
                if ($x -ge $toastX0 -and $y -ge $toastY0) { continue }
                $c = $bmp.GetPixel($x, $y)
                $key = ($c.R * 65536 + $c.G * 256 + $c.B)
                if ($decor.ContainsKey($key)) { continue }
                [void]$lums.Add((Get-RelLum $c.R $c.G $c.B))
                if ($hist.ContainsKey($key)) { $hist[$key]++ } else { $hist[$key] = 1 }
            }
        }
        $arr = $lums.ToArray()
        [Array]::Sort($arr)
        $n = $arr.Length
        $mean = 0.0
        foreach ($v in $arr) { $mean += $v }
        $mean = $mean / $n
        $median = $arr[[int]($n / 2)]
        $p01 = $arr[[int]($n * 0.01)]
        $p99 = $arr[[int]($n * 0.99)]
        # 背景均值：只统计落在中位数附近 ±0.02 的像素（排除文字/色块）。
        $bgSum = 0.0; $bgN = 0
        foreach ($v in $arr) { if ([Math]::Abs($v - $median) -le 0.02) { $bgSum += $v; $bgN++ } }
        $bgMean = if ($bgN -gt 0) { $bgSum / $bgN } else { $median }
        $cLight = ($p99 + 0.05) / ([Math]::Max($median, 0.0001) + 0.05)
        $cDark = ($median + 0.05) / ($p01 + 0.05)
        $textContrast = [Math]::Max($cLight, $cDark)
        # 背景矩形均值（2026-12-13 改为**由实测卡片 bbox 推导**）：旧实现写死 client 比例
        # （x∈[80%,95.5%]、y∈[76.1%,82.1%]，450x670 下即 x=360..429），而 UI 卡片宽由 426 改为 395
        # （右框 x=414）后，该矩形压到卡片右框上、采到卡片边缘像素 ⇒ 装置随 UI 改动假红。
        # 现从截图实测卡片 bbox（卡片色 浅 #ffffff / 深 #252a31，±3，与 Get-CardBands 同口径），
        # 再取卡片**右侧留白带**；规则页无卡片（大文本域占满），沿用「? 帮助」右侧空白带。
        # 留白带取不到（卡片贴边 <12px、或纵向带高不足）时退回旧比例矩形，保证不突然失灵。
        $rectSrc = 'ratio'
        # 2026-12-13（accept4，lead 授权）：横向起点由 80%（450 宽下 360）改到卡片右框之外（416），
        # 只动采样域、不动容差。原因：卡片色检测对"非纯白卡片"（settings 页 #f7f8f8 与 #ffffff 差 7–8 > ±3）
        # 不命中 ⇒ 落到本回退矩形；旧起点 360 会压到卡片右框描边（x=414，色 #245ac7），把底色均值从
        # 0.9345 拉低到 0.9228（diff 0.0117 > 容差 ±0.004）造成假红。纵向带 y=76.1%..82.1% 与容差均未改。
        $rx0 = [int]($bmp.Width * 0.9245); $rx1 = [int]($bmp.Width * 0.955)
        $ry0 = [int]($bmp.Height * 0.761); $ry1 = [int]($bmp.Height * 0.821)
        if ($BgcProfile -eq 'rules') {
            # 规则页没有卡片、大文本域占满页面，卡片色检测会把文本域本身当成卡片 ⇒ 沿用固定带
            # （页签行下方第一条带，右半页无控件）。
            $rectSrc = 'rules-strip'
            $rx0 = [int]($bmp.Width * 0.50); $rx1 = [int]($bmp.Width * 0.95)
            $ry0 = [int]($bmp.Height * 0.105); $ry1 = [int]($bmp.Height * 0.145)
        } else {
            $cardDark = ($median -lt 0.5)
            $cardR = 0xff; $cardG = 0xff; $cardB = 0xff
            if ($cardDark) { $cardR = 0x25; $cardG = 0x2a; $cardB = 0x31 }
            $cardLo = $bmp.Width; $cardHi = -1; $cardTopY = -1; $cardBotY = -1
            for ($cy = [int]($bmp.Height * 0.10); $cy -lt [int]($bmp.Height * 0.90); $cy += 3) {
                $hit = 0; $tot = 0; $rowLo = $bmp.Width; $rowHi = -1
                for ($cx = 10; $cx -lt ($bmp.Width - 10); $cx += 3) {
                    $c = $bmp.GetPixel($cx, $cy); $tot++
                    if ([Math]::Abs($c.R - $cardR) -le 3 -and [Math]::Abs($c.G - $cardG) -le 3 -and [Math]::Abs($c.B - $cardB) -le 3) {
                        $hit++
                        if ($cx -lt $rowLo) { $rowLo = $cx }
                        if ($cx -gt $rowHi) { $rowHi = $cx }
                    }
                }
                # 一行里 ≥30% 采样点落在卡片色上即视为"卡片行"（卡片自带内边距/文字，故不要求更高）。
                if ($tot -gt 0 -and $hit -ge [int]($tot * 0.30)) {
                    if ($cardTopY -lt 0 -or $cy -lt $cardTopY) { $cardTopY = $cy }
                    $cardBotY = $cy
                    if ($rowLo -lt $cardLo) { $cardLo = $rowLo }
                    if ($rowHi -gt $cardHi) { $cardHi = $rowHi }
                }
            }
            # 右界留 20px：右侧 x≈430..438 有浮动滚动条（theme_shots.ps1 旧注释已记该条带随滚动变化），
            # 把滚动条算进来会拉低底色均值（实测浅色设置页 0.9345→0.9248，差 0.0097 假红）。
            if ($cardHi -ge 0 -and (($bmp.Width - 20) - ($cardHi + 4)) -ge 12 -and $cardBotY -gt ($cardTopY + 8)) {
                $rectSrc = 'card-margin'
                $rx0 = $cardHi + 4; $rx1 = $bmp.Width - 20
                # 纵向仍沿用"内容区右下空白带"的旧比例：本次假红的变量是**卡片变宽导致横向压到卡片**，
                # 纵向带（76.1%..82.1%）实测恒为空白；若纵向改由卡片 bbox 推导，会落到下方另一张卡片/
                # 次级面板上（实测深色设置页 bg_rect 从 0.0339 抬到 0.038，与 Go 基线 0.0339 差 0.0041
                # 会超容差假红）。纵向若真的失灵，由下面的自检（离群占比/均值-中位数差）兜住并回退。
                $ry0 = [int]($bmp.Height * 0.761); $ry1 = [int]($bmp.Height * 0.821)
            }
        }
        # 自检：推导出的留白带必须真是空白底色（离群 ≤6% 且均值-中位数差 ≤0.01），否则回退旧比例矩形。
        if ($rectSrc -eq 'card-margin') {
            $probe = Measure-RectLum $bmp $rx0 $ry0 $rx1 $ry1
            if ($null -eq $probe -or $probe.outlier_frac -gt 0.06 -or [Math]::Abs($probe.mean - $probe.median) -gt 0.01) {
                $rectSrc = 'ratio-fallback'
                # 2026-12-13（accept4，lead 授权）：回退矩形与主回退同口径，横向起点同样改到卡片右框之外 416，
                # 避免压到卡片右框描边（见上方 ratio 分支注释）。容差 ±0.004 与纵向带未改。
                $rx0 = [int]($bmp.Width * 0.9245); $rx1 = [int]($bmp.Width * 0.955)
                $ry0 = [int]($bmp.Height * 0.761); $ry1 = [int]($bmp.Height * 0.821)
            }
        }
        $rgSum = 0.0; $rgN = 0
        for ($ry = $ry0; $ry -lt $ry1; $ry++) {
            for ($rx = $rx0; $rx -lt $rx1; $rx++) {
                $c2 = $bmp.GetPixel($rx, $ry)
                $rgSum += (Get-RelLum $c2.R $c2.G $c2.B); $rgN++
            }
        }
        $bgRect = if ($rgN -gt 0) { $rgSum / $rgN } else { $median }
        # 正文配对对比度：底色取 bgRect 的等值色（矩形内为纯底色时 rel-lum 即底色亮度）；
        # 文字色取"与底色对比 >=3 且出现次数最多"的颜色，避免把抗锯齿分位当正文。
        $bgLum = $bgRect
        $bestKey = $null; $bestCount = 0; $bestContrast = 0.0
        foreach ($kv in $hist.GetEnumerator()) {
            if ($kv.Value -lt 10) { continue }
            $r2 = [int](($kv.Key -band 0xFF0000) / 65536)
            $g2 = [int](($kv.Key -band 0x00FF00) / 256)
            $b2 = [int]($kv.Key -band 0x0000FF)
            $lum2 = Get-RelLum $r2 $g2 $b2
            $hi = [Math]::Max($lum2, $bgLum); $lo = [Math]::Min($lum2, $bgLum)
            $ct2 = ($hi + 0.05) / ($lo + 0.05)
            if ($ct2 -ge 3.0 -and $ct2 -le 21.0 -and $kv.Value -gt $bestCount) {
                $bestCount = $kv.Value; $bestKey = $kv.Key; $bestContrast = $ct2
            }
        }
        $modalKey = ($hist.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1).Key
        $bgHex = '#{0:x6}' -f $modalKey
        $textHex = if ($null -ne $bestKey) { '#{0:x6}' -f $bestKey } else { '' }
        $textPairContrast = [Math]::Round($bestContrast, 2)
        return [pscustomobject]@{
            path = $path; mean_luminance = [Math]::Round($mean, 4); bg_mean = [Math]::Round($bgMean, 4)
            bg_rect = [Math]::Round($bgRect, 4)
            bg_color = $bgHex; text_color = $textHex; text_pair_contrast = $textPairContrast
            bg_median = [Math]::Round($median, 4); p01 = [Math]::Round($p01, 4); p99 = [Math]::Round($p99, 4)
            text_contrast = [Math]::Round($textContrast, 2)
            # 证据字段（2026-12-13）：采样带上界实测值、被白名单剔除的颜色数（判据可回溯）。
            band_end = $yBandEnd; decor_colors = $decor.Count
            # 底色矩形来源与坐标（'card-margin'＝按实测卡片 bbox 推导；'ratio'/'rules-strip'＝回退路径）。
            bg_rect_src = $rectSrc; bg_rect_box = ($rx0.ToString() + ',' + $ry0 + ',' + $rx1 + ',' + $ry1)
        }
    }
    finally { $bmp.Dispose() }
}

# ---- WithTraffic（运行态主页）辅助 ----
# 滚轮向下：MOUSEEVENTF_WHEEL 的 data 用 DWORD 表示负格数（-120 = 0xFFFFFF88）。
function Invoke-Wheel([IntPtr]$hwnd, [int]$clientX, [int]$clientY, [int]$notches) {
    $p = New-Object TSWin+POINT
    $p.X = $clientX; $p.Y = $clientY
    [void][TSWin]::ClientToScreen($hwnd, [ref]$p)
    [void][TSWin]::SetCursorPos($p.X, $p.Y)
    Start-Sleep -Milliseconds 80
    $down = [uint32]4294967176
    for ($k = 0; $k -lt $notches; $k++) {
        [TSWin]::mouse_event(0x0800, 0, 0, $down, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 25
    }
}

# 卡片存在性判据（运行态主页）：卡片底色浅 #ffffff / 深 #252a31，与页面底色（浅 #f5f8fa /
# 深 #2f343c）不同。逐行统计 x∈[10,w-10] 隔点采样中"卡片色（±3/通道）"占比 ≥70% 的行；
# 连续行 ≥18px 记一张卡（折叠卡片高度≈30px：上下内边距 5+5 + 11px 正文行）。
# 只扫 y∈[44,500)：避开右下 toast（y≥522）与页底启动/停止浮层。
function Get-CardBands([string]$Path, [string]$themeName) {
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $w = $bmp.Width; $h = $bmp.Height
        $cardR = 0xff; $cardG = 0xff; $cardB = 0xff
        if ($themeName -eq 'dark') { $cardR = 0x25; $cardG = 0x2a; $cardB = 0x31 }
        $yEnd = [Math]::Min(500, $h - 60)
        $rows = New-Object System.Collections.Generic.List[int]
        for ($y = 44; $y -lt $yEnd; $y++) {
            $hit = 0; $tot = 0
            for ($x = 10; $x -lt ($w - 10); $x += 2) {
                $c = $bmp.GetPixel($x, $y)
                $tot++
                if ([Math]::Abs($c.R - $cardR) -le 3 -and [Math]::Abs($c.G - $cardG) -le 3 -and [Math]::Abs($c.B - $cardB) -le 3) { $hit++ }
            }
            if ($tot -gt 0 -and $hit -ge [int]($tot * 0.70)) { $rows.Add($y) }
        }
        $bands = New-Object System.Collections.ArrayList
        $startY = -1; $lastY = -1
        foreach ($y in $rows) {
            if ($startY -lt 0) { $startY = $y; $lastY = $y }
            elseif ($y -eq ($lastY + 1)) { $lastY = $y }
            else {
                if (($lastY - $startY + 1) -ge 18) { [void]$bands.Add([pscustomobject]@{ top = $startY; bottom = $lastY }) }
                $startY = $y; $lastY = $y
            }
        }
        if ($startY -ge 0 -and ($lastY - $startY + 1) -ge 18) { [void]$bands.Add([pscustomobject]@{ top = $startY; bottom = $lastY }) }
        return @($bands)
    }
    finally { $bmp.Dispose() }
}

# 启动/停止浮层蓝按钮顶边（client y）：页底 40px 通栏 `pal.primary` #2b6ecb 大色块。
# 在 y∈[84%,93%) 内找"每行 ≥100 个主蓝色采样点（每 3px 一采，按钮宽 450px≈147 点）"的最上一行。
function Get-ButtonTop([string]$Path) {
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $h = $bmp.Height; $w = $bmp.Width
        # 2026-12-12 P4-1：上界由 [int]($h*0.93)=623 改为 $h-2（668）。原上界把目标几何 top=623 排除在
        # 开区间外，连现几何 top=624 也扫不到（返回 -1）⇒ Assert-Bottom 必然 throw，等于死代码。
        $y0 = [int]($h * 0.84); $y1 = $h - 2
        for ($y = $y0; $y -lt $y1; $y++) {
            $n = 0
            for ($x = 4; $x -lt ($w - 4); $x += 3) {
                $c = $bmp.GetPixel($x, $y)
                if ((($c.B - $c.R) -ge 80) -and ($c.B -ge 130) -and ($c.G -ge 50) -and ($c.G -le 160)) { $n++ }
            }
            if ($n -ge 100) { return $y }
        }
        return -1
    }
    finally { $bmp.Dispose() }
}

# 启停条几何测量（2026-12-12 P4；2026-12-13 判据修正）：测量目标＝**填充块**（`pal.primary` 实心
# 432×38），因为断言比的就是填充几何（Go 原版 17 张截图基线 623/38/9/440/9）。
# 旧实现只按"蓝色判色"取 bbox：判色 `B-R≥100`（主色 #2b6ecb 的 B-R=160）**同时命中** Blueprint
# `<Button>` 的 1px 描边（亮 `#3466ab` B−R=119 / 暗 `#417fd7` B−R=150）⇒ 量到的恒是外圈
# 622/40/8/441/8，与填充断言恒定差 1px（判据口径=填充、测量口径=外圈 ⇒ 8/8 假红）。
# 现改两步：①蓝色判色找行带（含描边）②带内**众数色**＝填充色，用该色求 bbox；
# 外圈值仍在同一对象里输出（`outer_*`），只作证据不参与判定——外圈依赖 1px 抗锯齿描边，
# 浅色主题余量只有 19（119−100），渲染/DPI 一变就会假红；填充是 432×38 实心块，稳定得多。
# 判色阈值保持 B-R≥100（不放宽测量口径）：收紧到 151 会让深色填充只剩 9 余量，更脆。
function Get-StopBar([string]$Path) {
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $w = $bmp.Width; $h = $bmp.Height
        $need = [int]($w * 0.5)
        # ---- ① 蓝带行区间（含 1px 描边）：从底往上找"整行 ≥50% 宽度蓝像素"的行带 ----
        $top = -1
        for ($y = $h - 1; $y -ge 0; $y--) {
            $n = 0
            for ($x = 0; $x -lt $w; $x++) {
                $c = $bmp.GetPixel($x, $y)
                if ((($c.B - $c.R) -ge 100) -and ($c.B -ge 130) -and ($c.G -ge 50) -and ($c.G -le 170)) { $n++ }
            }
            if ($n -ge $need) { $top = $y } elseif ($top -ge 0) { break }
        }
        if ($top -lt 0) { return $null }
        $bottom = $top
        for ($y = $top + 1; $y -lt $h; $y++) {
            $n = 0
            for ($x = 0; $x -lt $w; $x++) {
                $c = $bmp.GetPixel($x, $y)
                if ((($c.B - $c.R) -ge 100) -and ($c.B -ge 130) -and ($c.G -ge 50) -and ($c.G -le 170)) { $n++ }
            }
            if ($n -ge $need) { $bottom = $y } else { break }
        }
        # ---- ② 带内众数色＝填充色（实心块像素数远大于描边行与按钮文字）----
        $hist = @{}
        for ($y = $top; $y -le $bottom; $y++) {
            for ($x = 0; $x -lt $w; $x++) {
                $c = $bmp.GetPixel($x, $y)
                if ((($c.B - $c.R) -ge 100) -and ($c.B -ge 130) -and ($c.G -ge 50) -and ($c.G -le 170)) {
                    $k = ($c.R * 65536 + $c.G * 256 + $c.B)
                    if ($hist.ContainsKey($k)) { $hist[$k]++ } else { $hist[$k] = 1 }
                }
            }
        }
        if ($hist.Count -eq 0) { return $null }
        $fillKey = ($hist.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1).Key
        # 解码众数色必须用位掩码再整除：PowerShell 的 [int] 对 double 是**四舍五入**（不是截断），
        # 用 `[int](($key % 65536) / 256)` 会把 110.79 舍成 111 ⇒ 三通道里 G 偏 1、精确匹配恒失败
        # （实测 2026-12-13：fillKey=#2b6ecb 解出 fG=111，fTop 恒 -1）。掩码先把通道切干净，整除无小数。
        $fR = [int](($fillKey -band 0xFF0000) / 65536); $fG = [int](($fillKey -band 0x00FF00) / 256); $fB = [int]($fillKey -band 0x0000FF)
        # ---- ③ 填充色 bbox：行带内"该色像素 ≥50% 宽"的连续行；左右取填充中行 ----
        $fTop = -1; $fBottom = -1
        for ($y = $top; $y -le $bottom; $y++) {
            $n = 0
            for ($x = 0; $x -lt $w; $x++) {
                $c = $bmp.GetPixel($x, $y)
                if ($c.R -eq $fR -and $c.G -eq $fG -and $c.B -eq $fB) { $n++ }
            }
            if ($n -ge $need) { if ($fTop -lt 0) { $fTop = $y }; $fBottom = $y }
        }
        if ($fTop -lt 0) { return $null }
        $fillMid = $fTop + [int](($fBottom - $fTop) / 2)
        $fLeft = $w; $fRight = -1
        for ($x = 0; $x -lt $w; $x++) {
            $c = $bmp.GetPixel($x, $fillMid)
            if ($c.R -eq $fR -and $c.G -eq $fG -and $c.B -eq $fB) { if ($x -lt $fLeft) { $fLeft = $x }; if ($x -gt $fRight) { $fRight = $x } }
        }
        if ($fRight -lt 0) { return $null }
        # ---- ④ 外圈（旧口径，仅证据）：蓝带中行的左右边界 ----
        $midY = $top + [int](($bottom - $top) / 2)
        $lo = $w; $hi = -1
        for ($x = 0; $x -lt $w; $x++) {
            $c = $bmp.GetPixel($x, $midY)
            if ((($c.B - $c.R) -ge 100) -and ($c.B -ge 130) -and ($c.G -ge 50) -and ($c.G -le 170)) { if ($x -lt $lo) { $lo = $x }; if ($x -gt $hi) { $hi = $x } }
        }
        return [pscustomobject]@{
            top = $fTop; bottom = $fBottom; height = ($fBottom - $fTop + 1); left = $fLeft; right = $fRight; gap = ($h - 1 - $fBottom)
            fill_color = ('#{0:x6}' -f $fillKey)
            outer_top = $top; outer_bottom = $bottom; outer_height = ($bottom - $top + 1); outer_left = $lo; outer_right = $hi; outer_gap = ($h - 1 - $bottom)
        }
    }
    finally { $bmp.Dispose() }
}

# 启停条几何断言（P4；2026-12-13 判据修正）：断言对象＝**填充块**，目标值＝Go 原版 17 张截图
# 逐行逐列基线 top=623 h=38 left=9 right=440 gap=9。像素复核（docs/ACCEPT_20261213.md §4.2a）：
# light/dark 0-home 填充边界恰为 x=9..440、y=623..660、下方留白 9，与基线逐项相同；其外侧 1px
# 描边（y=622/661、x=8/441）属 Blueprint `<Button>` 边框，同图输出作证据但不参与判定。
# 历史沿革：2026-12-12 一度把期望值改成外框 622/40/8/441/8（当时测量取的是外圈）——那只是让
# "断言向测量低头"；本次改回填充并把**测量**改成填充 bbox，才是"测量测它声称要测的东西"。
function Assert-StopBar([string]$Path, [string]$Label) {
    $expTop = 623; $expH = 38; $expLeft = 9; $expRight = 440; $expGap = 9
    $sb = Get-StopBar $Path
    if ($null -eq $sb) {
        $line = ("  stopbar " + $Label + " result=MISSING expect=" + $expTop + "/" + $expH + "/" + $expLeft + "/" + $expRight + "/" + $expGap)
        [void]$script:StopBarChecks.Add([pscustomobject]@{ label = $Label; ok = $false; line = $line })
        Write-Step $line
        return
    }
    $ok = ($sb.top -eq $expTop) -and ($sb.height -eq $expH) -and ($sb.left -eq $expLeft) -and ($sb.right -eq $expRight) -and ($sb.gap -eq $expGap)
    $line = ("  stopbar " + $Label + " top=" + $sb.top + " h=" + $sb.height + " left=" + $sb.left + " right=" + $sb.right + " gap=" + $sb.gap + " fill=" + $sb.fill_color + " outer=" + $sb.outer_top + "/" + $sb.outer_height + "/" + $sb.outer_left + "/" + $sb.outer_right + "/" + $sb.outer_gap + " expect=" + $expTop + "/" + $expH + "/" + $expLeft + "/" + $expRight + "/" + $expGap + " result=" + $(if ($ok) { 'OK' } else { 'MISMATCH' }))
    [void]$script:StopBarChecks.Add([pscustomobject]@{ label = $Label; ok = $ok; line = $line; fill = $sb.fill_color; outer = ($sb.outer_top.ToString() + '/' + $sb.outer_height + '/' + $sb.outer_left + '/' + $sb.outer_right + '/' + $sb.outer_gap) })
    Write-Step $line
}

# 最底部文字行 bbox：底色取扫描带（y∈[Y0,Y1)）出现次数最多的颜色，逐行统计与底色相对亮度差
# >0.12 的像素（≥8 px 记文字行），返回最后一条文字行 {top,bottom,left,right}。
function Get-LastTextRow([string]$Path, [int]$Y0, [int]$Y1) {
    $bmp = New-Object System.Drawing.Bitmap($Path)
    try {
        $w = $bmp.Width; $h = $bmp.Height
        if ($Y1 -gt $h) { $Y1 = $h }
        $hist = @{}
        for ($y = $Y0; $y -lt $Y1; $y += 2) {
            for ($x = 6; $x -lt ($w - 6); $x += 3) {
                $c = $bmp.GetPixel($x, $y)
                $k = ($c.R * 65536 + $c.G * 256 + $c.B)
                if ($hist.ContainsKey($k)) { $hist[$k]++ } else { $hist[$k] = 1 }
            }
        }
        $bgKey = ($hist.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1).Key
        $bgR = [int]($bgKey / 65536); $bgG = [int](($bgKey % 65536) / 256); $bgB = [int]($bgKey % 256)
        $bgL = Get-RelLum $bgR $bgG $bgB
        # 按"连续墨迹行"分组：最后一条文字行的 bbox 取它所在行组自己的 top/bottom/left/right，
        # 而不是整条扫描带的第一行（旧实现把 top 记成页面其它文字行，报告里 bbox 失真）。
        $lastTop = -1; $lastBottom = -1; $lastLeft = -1; $lastRight = -1
        $runStart = -1; $runLeft = -1; $runRight = -1
        for ($y = $Y0; $y -lt $Y1; $y++) {
            $n = 0; $lo = $w; $hi = -1
            for ($x = 6; $x -lt ($w - 6); $x++) {
                $c = $bmp.GetPixel($x, $y)
                if ([Math]::Abs((Get-RelLum $c.R $c.G $c.B) - $bgL) -gt 0.12) {
                    $n++
                    if ($x -lt $lo) { $lo = $x }
                    if ($x -gt $hi) { $hi = $x }
                }
            }
            if ($n -ge 8) {
                if ($runStart -lt 0) { $runStart = $y; $runLeft = $lo; $runRight = $hi }
                else {
                    if ($lo -lt $runLeft) { $runLeft = $lo }
                    if ($hi -gt $runRight) { $runRight = $hi }
                }
                $lastTop = $runStart; $lastBottom = $y; $lastLeft = $runLeft; $lastRight = $runRight
            }
            else { $runStart = -1 }
        }
        if ($lastBottom -lt 0) { return $null }
        return [pscustomobject]@{ bottom = $lastBottom; top = $lastTop; left = $lastLeft; right = $lastRight; rows = ($lastBottom - $lastTop + 1) }
    }
    finally { $bmp.Dispose() }
}

# 底部留白断言：取截图最底部文字行 bbox，断言 bottom < 浮层顶 - 2（client 坐标）。
function Assert-Bottom([string]$Path, [string]$Label) {
    $btnTop = Get-ButtonTop $Path
    if ($btnTop -lt 0) { throw ('底部浮层按钮未找到：' + $Label) }
    $row = Get-LastTextRow $Path 44 ($btnTop - 1)
    if ($null -eq $row) { throw ('底部文字行为空：' + $Label) }
    if ($row.bottom -ge ($btnTop - 2)) { throw ('底部文字行未让出浮层：' + $Label + ' text_bottom=' + $row.bottom + ' button_top=' + $btnTop) }
    [void]$script:BottomChecks.Add([pscustomobject]@{ label = $Label; text_top = $row.top; text_bottom = $row.bottom; text_left = $row.left; text_right = $row.right; button_top = $btnTop; gap = ($btnTop - $row.bottom) })
    Write-Step ("  bottom " + $Label + " text=" + $row.top + ".." + $row.bottom + " buttonTop=" + $btnTop + " gap=" + ($btnTop - $row.bottom))
}

# 到末校验：对同一点再滚 15 格后截图哈希不变 ⇒ 已到页末（不动点）。
# 否则说明还有可滚内容，"滚到底截图"不可信（实测 2026-12-09：过滤页旧滚点在 220,480
# 落在内层列表里，只滚内层、外层没到页末，截图仍是页首）。
# 注：日志页右下「0 秒前」相对时间会随时间跳变，故只在无定时文案的过滤页/设置页启用。
function Assert-AtEnd([IntPtr]$hwnd, [int]$clientX, [int]$clientY, [string]$shotPath, [string]$Label) {
    $h1 = (Get-FileHash $shotPath -Algorithm SHA256).Hash
    Invoke-Wheel $hwnd $clientX $clientY 15
    Start-Sleep -Milliseconds 1300
    $probe = [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($shotPath), 'scroll-end-probe.png')
    [void](Save-ClientShot $hwnd $probe)
    $h2 = (Get-FileHash $probe -Algorithm SHA256).Hash
    if ($h1 -ne $h2) { throw ('未滚到页末：' + $Label + '（同点再滚 15 格后画面仍变化）') }
    Write-Step ("  scroll-end " + $Label + " OK（不动点 hash=" + $h1.Substring(0, 12) + "）")
}

# ---- 只测量模式（不启动 GUI）：对归档截图重算启停条＋正文色判据 ----
# 为什么需要：判据自身也要能回归——同一批 PNG 上"改前/改后"可直接对账；负样本（人为错位的图）
# 走同一入口，能证明判据没被放宽。本分支不截屏、不点鼠标、不依赖前台窗口。
if (-not [string]::IsNullOrEmpty($MeasureOnlyDir)) {
    if (-not (Test-Path -LiteralPath $MeasureOnlyDir)) { Write-Output ("THEMESHOTS=ENV_MISSING 目录不存在：" + $MeasureOnlyDir); exit 2 }
    $monShots = @(Get-ChildItem -LiteralPath $MeasureOnlyDir -Filter '*.png' -File |
        Where-Object { $_.Name -match '^(light|dark)-\d+-[a-z]+\.png$' } | Sort-Object Name)
    if ($monShots.Count -eq 0) { Write-Output ("THEMESHOTS=ENV_MISSING 无可测截图：" + $MeasureOnlyDir); exit 2 }
    $script:StopBarChecks = New-Object System.Collections.ArrayList
    foreach ($s in $monShots) {
        $monTheme = ($s.Name -split '-')[0]
        $monTab = ($s.BaseName -split '-')[-1]
        Assert-StopBar $s.FullName ($monTheme + '/' + $monTab)
        $monM = Measure-Shot $s.FullName -BgcProfile $(if ($monTab -eq 'rules') { 'rules' } else { 'default' })
        Write-Output ("  measure " + $monTheme + "/" + $monTab + " text=" + $monM.text_color + " pair=" + $monM.text_pair_contrast + ":1 bg=" + $monM.bg_color + " bg_rect=" + $monM.bg_rect + " rect_src=" + $monM.bg_rect_src + " rect_box=" + $monM.bg_rect_box + " band_end=" + $monM.band_end + " decor_colors=" + $monM.decor_colors)
    }
    $monFails = @($script:StopBarChecks | Where-Object { -not $_.ok })
    Write-Output ("THEMESHOTS_STOPBAR=" + $(if ($monFails.Count -eq 0) { 'PASS' } else { 'FAIL' }) + " checks=" + @($script:StopBarChecks).Count + " mismatches=" + $monFails.Count)
    Write-Output ("THEMESHOTS_MEASUREONLY dir=" + $MeasureOnlyDir + " shots=" + $monShots.Count + " stopbar_fail=" + $monFails.Count)
    if ($monFails.Count -eq 0) { exit 0 } else { exit 1 }
}

$ts = Get-Date -Format 'yyyyMMdd-HHmmss'
$outDir = Join-Path $OutRoot ("theme-" + $ts)
New-Item -ItemType Directory -Force $outDir | Out-Null
# 4 个页签（原版 IA）+ 第 5 张是主页内的二级「日志」页（不是页签）。
$tabNames = @('主页', '过滤列表', '规则', '设置')
$tabs = @('home', 'filters', 'rules', 'settings')
$results = New-Object System.Collections.ArrayList
$problems = New-Object System.Collections.ArrayList
$script:TrafficShots = New-Object System.Collections.ArrayList
$script:BottomChecks = New-Object System.Collections.ArrayList
$script:StopBarChecks = New-Object System.Collections.ArrayList

$themeIdx = 0
foreach ($theme in @('light', 'dark')) {
    $themeIdx++
    $work = Join-Path $outDir ("work-" + $theme)
    $cfgDir = Join-Path $work 'cfg'
    $dataDir = Join-Path $work 'data'
    New-Item -ItemType Directory -Force $cfgDir | Out-Null
    New-Item -ItemType Directory -Force $dataDir | Out-Null

    # 配置：以样例为底，只覆盖 ui.theme（保留 Go 真实配置形态，缺 ui 段也补上）。
    $cfg = Get-Content $SampleCfg -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($null -eq $cfg.ui) { $cfg | Add-Member -NotePropertyName ui -NotePropertyValue ([pscustomobject]@{ theme = $theme }) -Force }
    else { $cfg.ui | Add-Member -NotePropertyName theme -NotePropertyValue $theme -Force }
    if ($WithTraffic) {
        # 测试规则：只写进截图用配置副本，让「经真实代理」的请求必然命中过滤，从而产生真实
        # 请求日志卡片（不是往界面注入假数据）。样例配置缺 lastMigration 会重放 v0.16.0 迁移
        # （rules = myRules），故两处都写，否则会被迁移清空。
        $trafficRule = '||zen-traffic.test^'
        $cfg.filter.rules = @($trafficRule)
        $cfg.filter.myRules = @($trafficRule)
    }
    $json = $cfg | ConvertTo-Json -Depth 40
    [System.IO.File]::WriteAllText((Join-Path $cfgDir 'config.json'), $json, (New-Object System.Text.UTF8Encoding($false)))
    if (Test-Path $SampleData) { Copy-Item (Join-Path $SampleData '*') $dataDir -Recurse -Force -ErrorAction SilentlyContinue }

    $env:ZEN_PLUS_CONFIG_DIR = $cfgDir
    $env:ZEN_PLUS_DATA_DIR = $dataDir
    $proc = $null
    $srv = $null
    $guiOutFile = Join-Path $work 'gui.out'
    $guiErrFile = Join-Path $work 'gui.err'
    try {
        $port = $BasePort + $themeIdx - 1
        $hwnd = [IntPtr]::Zero
        # 2026-12-12 lead 裁定：dark 分支窗口未出现时重试一次，并抓子进程 stdout/stderr——
        # 只写"窗口未出现"无法区分"进程崩溃"与"被单实例锁挡掉"（实测被并发线的实例锁挡成假红）。
        for ($attempt = 1; $attempt -le 2; $attempt++) {
            if ($proc -and -not $proc.HasExited) {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 800
            }
            $proc = Start-Process -FilePath $Binary -ArgumentList @('--start', '--port', "$port") -PassThru `
                -RedirectStandardOutput $guiOutFile -RedirectStandardError $guiErrFile
            $hwnd = [IntPtr]::Zero
            $deadline = (Get-Date).AddSeconds($ReadySeconds)
            while ((Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 400
                if ($proc.HasExited) { break }
                $proc.Refresh()
                $h = $proc.MainWindowHandle
                if ($h -ne [IntPtr]::Zero) {
                    $title = $proc.MainWindowTitle
                    if ($title -like '*Zen*') { $hwnd = $h; break }
                }
            }
            if ($hwnd -ne [IntPtr]::Zero) { break }
            $o = if (Test-Path $guiOutFile) { [string](Get-Content $guiOutFile -Raw -ErrorAction SilentlyContinue) } else { '' }
            $e = if (Test-Path $guiErrFile) { [string](Get-Content $guiErrFile -Raw -ErrorAction SilentlyContinue) } else { '' }
            $exitText = if ($proc.HasExited) { $proc.ExitCode } else { 'running' }
            $o = ($o -replace '\s+', ' '); $e = ($e -replace '\s+', ' ')
            if ($o.Length -gt 400) { $o = $o.Substring(0, 400) }
            if ($e.Length -gt 400) { $e = $e.Substring(0, 400) }
            Write-Step ("   窗口未出现（{0}）attempt={1} exit={2} gui.out={3} gui.err={4}" -f $theme, $attempt, $exitText, $o, $e)
        }
        if ($hwnd -eq [IntPtr]::Zero) { throw ("窗口未出现（" + $theme + "，已重试 1 次；见上方 gui.out/gui.err）") }

        # 固定客户区 450x670（与既有验收标定一致），并置前台。
        $wr = New-Object TSWin+RECT
        $cr0 = New-Object TSWin+RECT
        [void][TSWin]::GetWindowRect($hwnd, [ref]$wr)
        [void][TSWin]::GetClientRect($hwnd, [ref]$cr0)
        $chromeW = ($wr.Right - $wr.Left) - ($cr0.Right - $cr0.Left)
        $chromeH = ($wr.Bottom - $wr.Top) - ($cr0.Bottom - $cr0.Top)
        [void][TSWin]::SetWindowPos($hwnd, [IntPtr]::Zero, $wr.Left, $wr.Top, (450 + $chromeW), (670 + $chromeH), 0x0004)
        Start-Sleep -Milliseconds 500
        [void][TSWin]::SetForegroundWindow($hwnd)
        Start-Sleep -Milliseconds 600

        $cr = New-Object TSWin+RECT
        [void][TSWin]::GetClientRect($hwnd, [ref]$cr)
        $cw = $cr.Right - $cr.Left
        $ch = $cr.Bottom - $cr.Top
        Write-Step ("theme=" + $theme + " client=" + $cw + "x" + $ch + " hwnd=" + $hwnd)

        # ---------- 页签/链接自动定位（2026-12-09：固定坐标随 5→4 页签失效） ----------
        # 先把本窗口强制带到前台再点一下页签栏左侧空白：CopyFromScreen 是截屏，被别的窗口盖住时
        # 截到的是别人的界面（实测 2026-12-09 首轮 probe 截到了资源管理器，页签聚类只找到 3 个乱簇）。
        [void](Ensure-Foreground $hwnd)
    # 2026-12-11 页签栏已移到顶部（原版布局）：点页头空白处收焦点，不再点底部（那里现在是启停按钮）。
    Invoke-Click $hwnd 5 20
        Start-Sleep -Milliseconds 500
        $probe = Join-Path $work 'probe-home.png'
    # 页签栏在顶部：客户区 y≈33..60（标题栏 32 + 页头 ~34，页签行 40..51）。
    $bandY0 = 33
    $bandY1 = 60
        # 2026-12-11 对齐原版：主页「查看全部日志」入口已随状态条移除（原版主页没有该链接），
        # 主题截图不再抓「日志」二级页（页签还剩 4 个），因此不再定位链接色。
        $clusters = @()
        $boundsDesc = ''
        for ($try = 1; $try -le 6; $try++) {
            [void](Ensure-Foreground $hwnd)
            Start-Sleep -Milliseconds 350
            if (-not (Save-ClientShot $hwnd $probe)) { Start-Sleep -Milliseconds 700; continue }
            $isApp = Test-ShotIsApp $probe
            if (-not $isApp) {
                Write-Step ("  probe 重试 " + $try + "：截图里没有页底主按钮（窗口不在前台/未画出），重新置前")
                Start-Sleep -Milliseconds 900
                continue
            }
            $clusters = @(Find-InkClusters -Path $probe -Y0 $bandY0 -Y1 $bandY1 -Threshold 0.30 -MinGap 14)
            $boundsDesc = (($clusters | ForEach-Object { "[" + $_.start + ".." + $_.end + "]" }) -join ' ')
            if ($clusters.Count -eq $tabNames.Count) { break }
            Write-Step ("  定位重试 " + $try + "：簇=" + $clusters.Count + "（" + $boundsDesc + "）")
            Start-Sleep -Milliseconds 700
        }
        if ($clusters.Count -ne $tabNames.Count) {
            throw ("页签自动定位失败（" + $theme + "）：期望 " + $tabNames.Count + " 个簇，实际 " + $clusters.Count + " 个；簇边界：" + $boundsDesc)
        }
        $tabX = @($clusters | ForEach-Object { [int]$_.center })
        $tabY = [int](($bandY0 + $bandY1) / 2)
        Write-Step ("  页签自动定位 n=" + $clusters.Count + " 中心x=" + ($tabX -join ',') + " y=" + $tabY + " 簇边界=" + $boundsDesc)

        for ($i = 0; $i -lt $tabs.Count; $i++) {
            # 4 个页签逐个点击（自动定位到的簇中心）。
            Invoke-Click $hwnd $tabX[$i] $tabY
            Start-Sleep -Milliseconds 900
            $shot = Join-Path $outDir ("{0}-{1}-{2}.png" -f $theme, $i, $tabs[$i])
            $ok = $false
            for ($try = 1; $try -le 3; $try++) {
                [void](Ensure-Foreground $hwnd)
                Start-Sleep -Milliseconds 250
                if (Save-ClientShot $hwnd $shot) {
                    $m = Measure-Shot $shot -BgcProfile $(if ($tabs[$i] -eq 'rules') { 'rules' } else { 'default' })
                    # 全黑/全白说明窗口被遮挡或未画出：重试。
                    # P4 追加：启停条测不出来（半绘制帧/被遮挡）也重拍，避免拿坏帧当证据。
                    if ($m.mean_luminance -gt 0.0005 -and (Get-Item $shot).Length -gt 4000 -and ($null -ne (Get-StopBar $shot))) { $ok = $true; break }
                }
                Start-Sleep -Milliseconds 700
            }
            if (-not $ok) { [void]$problems.Add("$theme/$($tabs[$i]) 截图失败"); continue }
            $m = Measure-Shot $shot -BgcProfile $(if ($tabs[$i] -eq 'rules') { 'rules' } else { 'default' })
            $m | Add-Member -NotePropertyName theme -NotePropertyValue $theme -Force
            $m | Add-Member -NotePropertyName tab -NotePropertyValue $tabs[$i] -Force
            [void]$results.Add($m)
            Write-Step ("  shot " + $tabs[$i] + " meanL=" + $m.mean_luminance + " bgL=" + $m.bg_mean + " bgRect=" + $m.bg_rect + " contrast=" + $m.text_contrast)
            # P4：每张静态图都核一次启停条几何（目标来自 Go 原版几何基线）。
            Assert-StopBar $shot ($theme + "/" + $tabs[$i])
        }

        # ⑤ 取证切片（只出图，不参与任何判定）：设置页「上游代理」区块在页面中部，需下滚才可见。
        # 累计下滚 4/8/12 格各存一张，供“端口输入框 + 同行控件”的局部前后对照。
        Invoke-Click $hwnd $tabX[3] $tabY
        Start-Sleep -Milliseconds 700
        [void](Ensure-Foreground $hwnd)
        $acc = 0
        foreach ($step in @(4, 4, 4)) {
            $acc += $step
            Invoke-Wheel $hwnd 220 400 $step
            Start-Sleep -Milliseconds 700
            [void](Ensure-Foreground $hwnd)
            $us = Join-Path $outDir ("{0}-3b-settings-upstream-{1}.png" -f $theme, $acc)
            if (-not (Save-ClientShot $hwnd $us)) { throw ('上游区块截图失败：' + $theme) }
        }
        Invoke-Wheel $hwnd 220 400 -12
        Start-Sleep -Milliseconds 600

        # ⑤b 取证切片（-TallH > 0 才跑，只出图，不参与判定）：把客户区加高到 $TallH，
        # 让设置页「上游代理」整卡（含 代理端口 / PAC 两行）在不动滚动条的情况下全部可见。
        # 依据: scripts/theme_shots.ps1:719-734（滚轮切片段在本机不产生实际滚动）
        # 移除条件: 滚轮切片段能稳定滚动后删除本块。
        if ($TallH -gt 0) {
            # 顶到屏幕左上（Top=0）：CopyFromScreen 只能截到屏幕内区域，窗口底边超出屏幕会截出黑带。
            [void][TSWin]::SetWindowPos($hwnd, [IntPtr]::Zero, 0, 0, (450 + $chromeW), ($TallH + $chromeH), 0x0004)
            Start-Sleep -Milliseconds 700
            [void](Ensure-Foreground $hwnd)
            Start-Sleep -Milliseconds 400
            $tall = Join-Path $outDir ("{0}-3b-settings-tall.png" -f $theme)
            if (-not (Save-ClientShot $hwnd $tall)) { throw ('设置页整卡截图失败：' + $theme) }
            Write-Step ("  tall " + $theme + " " + $tall)
            # 还原固定客户区 450x670（后续滚到底校验/退出流程按既有标定走）
            [void][TSWin]::SetWindowPos($hwnd, [IntPtr]::Zero, 0, 0, (450 + $chromeW), (670 + $chromeH), 0x0004)
            Start-Sleep -Milliseconds 500
            [void](Ensure-Foreground $hwnd)
        }

        if ($WithTraffic) {
            # ---- 运行态主页：真实流量（不 mock 注入数据）----
            # 回主页 → 起本地源站 18080 → curl 经真实代理端口：
            #   两个命中测试规则的请求（卡片 = 真实过滤决策记录）+ 一个本地源站请求（真实允许链路）。
            Invoke-Click $hwnd $tabX[0] $tabY
            Start-Sleep -Milliseconds 700
            $srv = Start-Process python -ArgumentList @('-m', 'http.server', '18080', '--bind', '127.0.0.1') -PassThru -WindowStyle Hidden `
                -RedirectStandardOutput (Join-Path $work 'traffic-srv.out') -RedirectStandardError (Join-Path $work 'traffic-srv.err')
            Write-Step ("  traffic 本地源站 PID=" + $srv.Id + " 127.0.0.1:18080")
            Start-Sleep -Milliseconds 900
            $proxyUrl = "http://127.0.0.1:$port"
            $urls = @('http://127.0.0.1:18080/', 'http://zen-traffic.test/a.js', 'http://zen-traffic.test/b.gif')
            # 2026-12-12 P4-4：造流量硬闸。旧实现只要求"3 位数字"，于是 `000`（代理没监听/连接被拒）
            # 也被当成成功，随后照常截图并把空状态喂给下游（P2 实测假值 cards=1 / card_right=448）。
            # 现在：出现 000 或 5xx ⇒ 重试一次；仍失败 ⇒ 直接 THEMESHOTS=FAIL reason=traffic_not_ready，不出假图。
            $codes = @()
            $trafficReason = ''
            for ($tt = 1; $tt -le 2; $tt++) {
                $codes = @()
                foreach ($u in $urls) {
                    $r = & curl.exe -s -m 8 -x $proxyUrl -o NUL -w '%{http_code}' $u 2>&1
                    $code = ($r -join '')
                    if ($LASTEXITCODE -ne 0 -or $code -notmatch '^\d{3}$') { $code = '000' }
                    $codes += ($u + ' -> ' + $code)
                    Start-Sleep -Milliseconds 250
                }
                Write-Step ("  traffic 第 " + $tt + " 次 " + ($codes -join '；'))
                $bad = @($codes | Where-Object { $_ -match '-> (000|5\d\d)$' })
                if ($bad.Count -gt 0) {
                    $trafficReason = 'codes=' + (($bad | ForEach-Object { ($_ -split ' -> ')[1] }) -join ',')
                    if ($tt -lt 2) { Write-Step ("  traffic 未就绪（" + $trafficReason + "），重试一次"); Start-Sleep -Milliseconds 900 }
                }
                else { $trafficReason = ''; break }
            }
            if (-not [string]::IsNullOrEmpty($trafficReason)) {
                throw ('造图链路未就绪：' + $trafficReason + ' reason=traffic_not_ready')
            }
            # 运行态主页截图 + 卡片断言（重试 5 次，防记录刚写入未刷新）
            $rtShot = Join-Path $outDir ("{0}-runtime-home.png" -f $theme)
            $cardBands = @()
            for ($try = 1; $try -le 5; $try++) {
                [void](Ensure-Foreground $hwnd)
                Start-Sleep -Milliseconds 250
                [void](Save-ClientShot $hwnd $rtShot)
                $cardBands = @(Get-CardBands $rtShot $theme)
                if ($cardBands.Count -ge 1) { break }
                Write-Step ("  runtime-home 第 " + $try + " 次未检出卡片，重试")
                Start-Sleep -Milliseconds 700
            }
            # P4-4：卡片数少于期望（命中规则的两条请求各一张卡）同样算造图未就绪，禁止拿空状态出图。
            $expectCards = 2
            if ($cardBands.Count -lt $expectCards) {
                throw ('造图链路未就绪：运行态主页卡片 ' + $cardBands.Count + ' 张 < 期望 ' + $expectCards + ' 张（' + $theme + '）reason=traffic_not_ready')
            }
            Write-Step ("  runtime-home " + $theme + " cards=" + $cardBands.Count + " bands=" + (($cardBands | ForEach-Object { '(' + $_.top + '..' + $_.bottom + ')' }) -join ' '))
            [void]$script:TrafficShots.Add([pscustomobject]@{ theme = $theme; kind = 'runtime-home'; path = $rtShot; cards = $cardBands.Count; bands = (($cardBands | ForEach-Object { "$($_.top)-$($_.bottom)" }) -join ',') })
            # 展开第一张卡片：展示 URL / 动作 / 规则 三节
            $firstCard = $cardBands[0]
            Invoke-Click $hwnd 220 ([int](($firstCard.top + $firstCard.bottom) / 2))
            Start-Sleep -Milliseconds 600
            [void](Ensure-Foreground $hwnd)
            $expShot = Join-Path $outDir ("{0}-runtime-home-expanded.png" -f $theme)
            [void](Save-ClientShot $hwnd $expShot)
            [void]$script:TrafficShots.Add([pscustomobject]@{ theme = $theme; kind = 'runtime-home-expanded'; path = $expShot })

            # ---- 滚到底校验：过滤列表/设置 ----
            # 2026-12-11 对齐原版后：页签在顶部、底部是启停按钮的实占面板（不是悬浮覆盖层），
            # 旧「底部浮层留白（文本不得压到浮层顶）」断言已删除；日志二级页入口也随状态条移除。
            # 滚轮点 (220,560)：位于页面外层滚动区内、过滤页内层列表（y≈494 结束）之外；
            # 旧滚点 (220,480) 落在内层列表里，只滚内层、外层未到页末（实测 2026-12-09 截图仍在页首）。
            # 过滤/设置页各加一道 Assert-AtEnd（同点再滚 15 格画面不变 ⇒ 真到页末）。
            foreach ($bp in @(@{ idx = 1; name = 'filters' }, @{ idx = 3; name = 'settings' })) {
                Invoke-Click $hwnd $tabX[$bp.idx] $tabY
                Start-Sleep -Milliseconds 700
                [void](Ensure-Foreground $hwnd)
                if ($bp.idx -eq 3) {
                    # ⑤ 取证切片：设置页「上游代理」区块位于页面中部，直接滚到底会越过它。
                    # 分档下滚（累计 4/8/12 格）各存一张，只作局部前后对照，不参与任何判定。
                    $acc = 0
                    foreach ($step in @(4, 4, 4)) {
                        $acc += $step
                        Invoke-Wheel $hwnd 220 400 $step
                        Start-Sleep -Milliseconds 700
                        [void](Ensure-Foreground $hwnd)
                        $us = Join-Path $outDir ("{0}-3b-settings-upstream-{1}.png" -f $theme, $acc)
                        if (-not (Save-ClientShot $hwnd $us)) { throw ('上游区块截图失败：' + $theme) }
                    }
                    Invoke-Wheel $hwnd 220 400 -12
                    Start-Sleep -Milliseconds 500
                }
                Invoke-Wheel $hwnd 220 560 45
                Start-Sleep -Milliseconds 1200
                $bshot = Join-Path $outDir ("{0}-bottom-{1}.png" -f $theme, $bp.name)
                if (-not (Save-ClientShot $hwnd $bshot)) { throw ('滚到底截图失败：' + $theme + '/' + $bp.name) }
                Assert-AtEnd $hwnd 220 560 $bshot ($theme + '/' + $bp.name)
            }
            if ($srv -and -not $srv.HasExited) { Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue }
            $srv = $null
        }

        # 退出：优先走 --quit（命名事件），1.5s 未退再杀本 PID。
        $quit = Start-Process -FilePath $Binary -ArgumentList @('--quit') -PassThru -Wait `
            -RedirectStandardOutput (Join-Path $work 'quit.out') -RedirectStandardError (Join-Path $work 'quit.err')
        if (-not $proc.HasExited) { Start-Sleep -Milliseconds 1500 }
    }
    catch {
        [void]$problems.Add($_.Exception.Message)
        Write-Step ("  ERROR " + $_.Exception.Message)
    }
    finally {
        if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
        if ($srv -and -not $srv.HasExited) { Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue }
        $env:ZEN_PLUS_CONFIG_DIR = $null
        $env:ZEN_PLUS_DATA_DIR = $null
    }
}

# 判定：|bg_rect - L_go| <= 0.004（逐页，亮/暗各对原版）；正文配对对比度 >= 4.5（逐页）。
$verdicts = New-Object System.Collections.ArrayList
foreach ($theme in @('light', 'dark')) {
    $items = @($results | Where-Object { $_.theme -eq $theme })
    if ($items.Count -eq 0) { [void]$verdicts.Add([pscustomobject]@{ theme = $theme; checks = "no-shots"; ok = $false }); continue }
    $meanL = [Math]::Round((($items | Measure-Object -Property mean_luminance -Average).Average), 4)
    $bgL = [Math]::Round((($items | Measure-Object -Property bg_mean -Average).Average), 4)
    $bgRectAvg = [Math]::Round((($items | Measure-Object -Property bg_rect -Average).Average), 4)
    $minPairContrast = [Math]::Round((($items | Measure-Object -Property text_pair_contrast -Minimum).Minimum), 2)
    $lGo = if ($theme -eq 'light') { [Math]::Round($script:LGoLight, 4) } else { [Math]::Round($script:LGoDark, 4) }
    $pageFails = @()
    $pageOk = @()
    $pageRows = @()
    foreach ($it in $items) {
        $diff = [Math]::Round([Math]::Abs($it.bg_rect - $lGo), 4)
        $okBg = ($diff -le $script:BgTolerance)
        $okCt = ($it.text_pair_contrast -ge 4.5)
        $okThis = ($okBg -and $okCt)
        $desc = ("{0}: bg_rect={1} diff={2} 正文对比={3}:1" -f $it.tab, $it.bg_rect, $diff, $it.text_pair_contrast)
        $pageRows += [pscustomobject]@{ tab = $it.tab; bg_rect = $it.bg_rect; l_go = $lGo; diff = $diff; text_pair_contrast = $it.text_pair_contrast; bg_color = $it.bg_color; text_color = $it.text_color; ok = $okThis }
        if ($okThis) { $pageOk += $desc } else { $pageFails += $desc }
    }
    $lumOk = ($pageFails.Count -eq 0)
    $ok = $lumOk
    [void]$verdicts.Add([pscustomobject]@{ theme = $theme; mean_luminance = $meanL; bg_mean = $bgL; bg_rect_avg = $bgRectAvg; l_go = $lGo; tolerance = $script:BgTolerance; pages = $pageRows; page_ok = $pageOk; page_fails = $pageFails; min_pair_contrast = $minPairContrast; ok = $ok })
}

$report = [pscustomobject]@{
    tool = 'theme_shots'; at = (Get-Date).ToString('o'); binary = $Binary
    binary_sha256 = (Get-FileHash -Algorithm SHA256 $Binary).Hash.ToLower()
    out = $outDir; shots = $results; verdicts = $verdicts; problems = $problems
    with_traffic = [bool]$WithTraffic; traffic_shots = $script:TrafficShots; bottom_checks = $script:BottomChecks; stopbar_checks = $script:StopBarChecks
}
$report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $outDir 'theme-report.json') -Encoding UTF8

$md = New-Object System.Collections.ArrayList
[void]$md.Add('# 明暗主题截图与客观测量')
[void]$md.Add('')
[void]$md.Add(('- 目录：`' + $outDir + '`'))
[void]$md.Add(('- 二进制：`' + $Binary + '` sha256=`' + $report.binary_sha256 + '`'))
[void]$md.Add('')
[void]$md.Add('| 主题 | 页签 | 背景矩形均值 bg_rect | 底色 hex | Go 原版 L_go | 差值 | 正文色 | 正文对比度(配对) | 旧分位对比度(参考) |')
[void]$md.Add('|---|---|---|---|---|---|---|---|---|')
foreach ($r in $results) {
    $lGoRow = if ($r.theme -eq 'light') { $script:LGoLight } else { $script:LGoDark }
    [void]$md.Add(("| {0} | {1} | {2} | {3} | {4} | {5} | {6} | {7}:1 | {8}:1 |" -f $r.theme, $r.tab, $r.bg_rect, $r.bg_color, [Math]::Round($lGoRow, 4), [Math]::Round([Math]::Abs($r.bg_rect - $lGoRow), 4), $r.text_color, $r.text_pair_contrast, $r.text_contrast))
}
[void]$md.Add('')
[void]$md.Add('Go 原版出处：`zen-desktop/frontend/src/App.css:4`（亮底 `#f5f8fa`）、`:11`（暗底 `rgb(47, 52, 60)`）、`:5`（亮字 `#000`）、`:12`（暗字 `#fff`）；L_go 用本脚本同一 `Get-RelLum` 折算。判据：|bg_rect − L_go| ≤ 0.004 且正文配对对比度 ≥ 4.5（逐页）。')
[void]$md.Add('## 判定')
foreach ($v in $verdicts) {
    if ($v.PSObject.Properties.Name -contains 'mean_luminance') {
        [void]$md.Add(("- {0}: L_go={1}、bg_rect 均值={2}（容差 ±{3}）、最低正文配对对比度={4}:1 → {5}" -f $v.theme, $v.l_go, $v.bg_rect_avg, $v.tolerance, $v.min_pair_contrast, $(if ($v.ok) { 'PASS' } else { 'FAIL' })))
        [void]$md.Add(("  - 逐页：{0}" -f (($v.page_ok + $v.page_fails) -join '，')))
        if ($v.page_fails.Count -gt 0) { [void]$md.Add(("  - 未达标页：{0}" -f ($v.page_fails -join '，'))) }
    }
    else { [void]$md.Add(("- {0}: {1}" -f $v.theme, $v.checks)) }
}
if ($problems.Count -gt 0) { [void]$md.Add(''); [void]$md.Add('## 问题'); foreach ($p in $problems) { [void]$md.Add('- ' + $p) } }
$md | Set-Content -LiteralPath (Join-Path $outDir 'theme-report.md') -Encoding UTF8

$runtimeShots = @($script:TrafficShots | Where-Object { $_.kind -eq 'runtime-home' })
$trafficOk = $true
if ($WithTraffic) {
    # 2026-12-11：日志二级页随主页状态条移除，滚到底校验只剩过滤列表/设置两页 × 两主题 = 4。
    $trafficOk = ($runtimeShots.Count -eq 2) -and (@($script:BottomChecks).Count -eq 4)
    Write-Output ("THEMESHOTS_WITH_TRAFFIC=" + $(if ($trafficOk) { 'PASS' } else { 'FAIL' }) + " runtime_home=" + $runtimeShots.Count + " bottom_checks=" + @($script:BottomChecks).Count + " out=" + $outDir)
}
# 页数不再写死 10（旧算法=2 主题 × 5 页，含已删除的日志页）：按 $tabs 实际页数 × 2 主题计。
# P4：启停条几何汇总（8 张静态图逐张核过 To Go 基线），以及造图硬闸的失败出口。
$stopBarFails = @($script:StopBarChecks | Where-Object { -not $_.ok })
Write-Output ("THEMESHOTS_STOPBAR=" + $(if ($stopBarFails.Count -eq 0) { 'PASS' } else { 'FAIL' }) + " checks=" + @($script:StopBarChecks).Count + " mismatches=" + $stopBarFails.Count)
$trafficNotReady = @($problems | Where-Object { $_ -match 'reason=traffic_not_ready' })
if ($trafficNotReady.Count -gt 0) {
    Write-Output ("THEMESHOTS=FAIL reason=traffic_not_ready detail=" + (($trafficNotReady -join ' | ')))
    exit 1
}
$allOk = ($problems.Count -eq 0) -and (@($verdicts | Where-Object { -not $_.ok }).Count -eq 0) -and ($results.Count -eq ($tabs.Count * 2)) -and $trafficOk -and ($stopBarFails.Count -eq 0) -and (@($script:StopBarChecks).Count -eq ($tabs.Count * 2))
if ($allOk) { Write-Output ("THEMESHOTS=PASS out=" + $outDir); exit 0 }
Write-Output ("THEMESHOTS=FAIL out=" + $outDir + " shots=" + $results.Count + " problems=" + $problems.Count)
exit 1
