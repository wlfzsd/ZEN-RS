# theme=ui-locks status=active date=2026-12-12
# 用途：把 zen-plus-rs\docs\UI_LAYOUT_ISSUES.md 里「改后不许回退」的三条界面断言做成可跑的像素锁。
#       只读截图 PNG，不碰任何 .rs（产品代码冻结期也能跑）。
#
# owner：sa-ui-locks（lead 裁定 scripts\ui_layout_locks.ps1 唯一写者）。当前基线：docs\UI_LOCKS_BASELINE.md。
#
# 调用：
#   pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ui_layout_locks.ps1 `
#        -ShotsDir E:\zen-smoke\theme-20261212-065702 -Out 测试临时\ui-locks-20261212\ui-locks.json
# 参数：
#   -ShotsDir <目录>   必填。截图目录（见下「需要的截图」）。
#   -Out <json>        必填。逐锁结果落盘路径（UTF-8 无 BOM；父目录不存在自动建）。
#   -Tol <int>         默认 6。像素「与底色/卡片色不同」的每通道阈值（文档 §1.4 同口径）。
#   -ContentRightInset 默认 9。视口右边界 = 图宽 − 9（450 客户区 → 441，文档 §2.3 / §4.3）。
#
# 需要的截图（缺任一张 ⇒ 该锁 state=SKIP reason=no_shot，退出码 2，绝不静默当通过）：
#   L1: {light,dark}-3-settings.png
#   L2: {light,dark}-runtime-home.png   运行态主页；必须含 ≥1 张「host 超长」的卡（否则触发不了 §2.3② 截断口径）
#   L3: {light,dark}-runtime-home.png ＋ 可选 {light,dark}-runtime-scrolled.png（滚动态，用于验浮条左右缘）
#
# 输出（stdout，机检用；每锁恰好一行 LOCK=，末行 UI_LOCKS=）：
#   LOCK=L1 state=PASS|FAIL|SKIP detail=<圈数> rings=.. blocks=.. ring=<矩形> edge=<描边色>
#   LOCK=L2 state=PASS|FAIL|SKIP detail=<最宽徽标px> tag_w=.. tag_h=.. ink=.. limit_w=180 limit_ink=433
#   LOCK=L3 state=PASS|FAIL|SKIP detail=<卡片右缘x> card_right=.. limit=429 bar=<visible|absent@x=N gap=M>
#   DETAIL <锁> ...                     仅 FAIL/SKIP 时追加逐图诊断
#   UI_LOCKS=<PASS|FAIL> passed=<n> failed=<m> skipped=<k>
# 退出码：0=三锁全 PASS；1=有 FAIL；2=用法错误或所需截图缺失。
#
# 判据出处（逐条对齐文档数值，不自创口径）：
#   L1 ← §1.2（`crates/zen-gui/src/ui/mod.rs:249-255`：`painter.rect` 1px 四边闭合、`StrokeKind::Inside`；色
#        `theme.rs:163/218` #fbb360 / #245ac7）、§1.4 验收、§6 LOCK-1。
#        **2026-12-13 判据反转（supersede，落点 docs\UI_LAYOUT_ISSUES.md §1.2.4）**：原判「内容区不得存在
#        闭合描边（去边）」，现判「**必须保留原版 1px 闭合描边**」——这圈描边是 Go 原版特征
#        （`zen-desktop/frontend/src/SettingsManager/index.css:10-14` 蓝 #245ac7、`:22-26` 橙 #fbb360），
#        且当前树 `x=12`/`x=437` 两列 #245ac7 连续 447 行、橙色分区边界都在（依据 docs\UI_GUARD_20261213.md ②、
#        Go 原图 `测试临时\ui-authority-20261211\13-settings-light-restored.png`）。
#        断言改为：每主题**存在 ≥1 圈**「整圈连续的非底色 1px 细线」——670 高视口下只有应用分区蓝框闭合，
#        高级分区橙框下边界落在视口之外 ⇒ 亮/暗各 1 圈（合计 rings=2 而非 4），故判据取「每主题 ≥1」。
#        「面积≥300px 且高≥30px 的实块不算细线」＝分区标题条不算描边，但标题条**必须仍在**（blocks≥1，
#        防「顺手把标题条一起删了」）。
#        失效条件：若再次裁决「去边」并**真正落到** `ui/mod.rs` 的 `painter.rect`，本判据须同步反转回 rings=0。
#        实现：竖细线＝列内连续墨迹 ≥60 行、合并宽 ≤3px、外侧列 ≥80% 行为底色；左右配对（间距 ≥300、
#        高 ≥60、Δy ≤3）；上/下边界 ±3 行内存在墨迹覆盖 ≥90% 的横线 ⇒ 计一圈。
#   L2 ← §2.3 期望值（可量化）：①徽标行总宽 ≤ 卡片内容宽 417px（卡宽 433 − 两侧各 8px）；
#        ②任一 Tag 宽 ≤ 180px（host 超 180 必须走 `short_text(host,22)` 截断；`status.rs:524-531` 现为
#        `layout_no_wrap`+`allocate_exact_size`，不截断）；③右侧组与 host Tag 之间 ≥ 8px；
#        §2.4 验收：band 内墨迹最右 ≤ 441−8=433，且 band 内不得有 x>441 的墨迹（溢出被裁）。
#        行高口径取 `tag()` 自身实现：font 11 + pad 2×2 ⇒ 单行 17px 左右，断言 14..24px（换行会破 24）。
#        文档 §2.3④「首卡顶部距视口上沿 ≥4px」本次**未**纳入锁：页头与滚动区之间没有可稳定识别
#        的分隔线（像素上无法定义"视口上沿"），见基线文档「未纳入断言」一节。
#   L3 ← §4.3 期望值：①卡片右缘 ≤ 429（= 视口右 441 − 浮条 8 − 空隙 4）；②浮条手柄左缘 ≥433（常态）且
#        与卡内墨迹 ≥4px。§4.4 验收：运行态主页截图 + 滚一次取浮条（浅 `#8b8b8b`、深 `#9f9f9f`，
#        `theme.rs:207/263`）。成因锚点：`theme.rs:389-400`（floating_allocated_width=0.0 + bar_width=12）、
#        `status.rs:343-348`（卡片宽度取满视口）。
#        浮条只在悬停/滚动时显形，静态截图常常抓不到 ⇒ 抓不到记 bar=absent（不判 FAIL，也不当通过；
#        主判据仍是卡片右缘 ≤429），见基线文档「边界」一节。
#
# 造图（本脚本不自造数据）：
#   - 8 张页面图：`scripts\theme_shots.ps1`；
#   - 运行态主页：`scripts\theme_shots.ps1 -WithTraffic` 会产出 `{theme}-runtime-home.png`
#     （`theme_shots.ps1:648-668`）。2026-12-12 实测该段在本构建不稳（light 造流量 curl 超时、
#     dark Get-CardBands 判 0 卡），且只造 3 条请求、不含超长 host，触发不了 §2.3② 的截断口径；
#     因此当前基线用 `测试临时\ui-locks-20261212\shot_traffic.ps1` 造 13 条请求（含 52 字符 host）
#     ＋滚动态。换图后重跑本脚本即可，脚本与造图脚本解耦。
#
# ⚠ 不启动/不杀任何进程：本脚本只读 PNG。
# ⚠ 结果时效：图与判定同批；基线数值以 docs\UI_LOCKS_BASELINE.md 头契约的 depends 指纹为准。

param(
    [string]$ShotsDir = '',
    [string]$Out = '',
    [int]$Tol = 6,
    [int]$ContentRightInset = 9
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$script:ExitCode = 0

# 任何未预期异常（含图像损坏）都归到"用法/输入错误"档（退出码 2），
# 绝不能让它冒成退出码 1——1 的语义是"产品违反锁"，被工具崩溃污染会让验收误判。
trap {
    Write-Output ('ERROR=' + $_.Exception.Message)
    Write-Output 'LOCK=L1 state=SKIP reason=measure_error detail=-1'
    Write-Output 'LOCK=L2 state=SKIP reason=measure_error detail=-1'
    Write-Output 'LOCK=L3 state=SKIP reason=measure_error detail=-1'
    Write-Output 'UI_LOCKS=FAIL passed=0 failed=0 skipped=3'
    exit 2
}

$script:ChromaThreshold = 40                      # 徽标判定：max(r,g,b) − min(r,g,b) ≥ 该值算「有彩色」
$script:BarHex = '#2b6ecb'                        # 底部启停条填充色（pal.primary，文档 §0/§5.3 实测）
$script:BarRgb = @(0x2b, 0x6e, 0xcb)
$script:BarTol = 10
$script:ScrollHex = @{ light = 0x8b; dark = 0x9f } # 浮条色（theme.rs:207/263）
$script:ScrollTol = 10
$script:TitleBarMinH = 24                         # 标题条实块最小高（名义 30px；容差留给去描边后的 29px）
$script:TitleBarMinW = 300                        # 文档「面积≥300px 且高≥30px 的实块不算」

function Write-UsageAndExit([string]$why) {
    Write-Output ('ERROR=' + $why)
    Write-Output 'USAGE: pwsh -NoProfile -File scripts\ui_layout_locks.ps1 -ShotsDir <截图目录> -Out <结果.json> [-Tol 6] [-ContentRightInset 9]'
    Write-Output 'LOCK=L1 state=SKIP reason=usage'
    Write-Output 'LOCK=L2 state=SKIP reason=usage'
    Write-Output 'LOCK=L3 state=SKIP reason=usage'
    Write-Output 'UI_LOCKS=FAIL passed=0 failed=0 skipped=3'
    exit 2
}

if ([string]::IsNullOrWhiteSpace($ShotsDir)) { Write-UsageAndExit 'shots_dir_empty' }
if ([string]::IsNullOrWhiteSpace($Out)) { Write-UsageAndExit 'out_empty' }
if (-not (Test-Path -LiteralPath $ShotsDir -PathType Container)) { Write-UsageAndExit ('shots_dir_missing dir=' + $ShotsDir) }
$pngAll = @(Get-ChildItem -LiteralPath $ShotsDir -Filter '*.png' -File -ErrorAction SilentlyContinue)
if ($pngAll.Count -eq 0) { Write-UsageAndExit ('no_png_in_dir dir=' + $ShotsDir) }

# 截图可解析性预检：坏图（改名/截断/非 PNG）不得落到"有 FAIL"档，必须是输入错误（退出码 2）
$badShots = @()
foreach ($need in @('light-3-settings.png', 'dark-3-settings.png', 'light-runtime-home.png', 'dark-runtime-home.png')) {
    $p = Join-Path $ShotsDir $need
    if (-not (Test-Path -LiteralPath $p)) { continue }
    try {
        $fs = [System.IO.File]::OpenRead($p)
        try { $sig = New-Object byte[] 8; $n = $fs.Read($sig, 0, 8) } finally { $fs.Dispose() }
        if ($n -lt 8 -or -not ($sig[0] -eq 0x89 -and $sig[1] -eq 0x50 -and $sig[2] -eq 0x4E -and $sig[3] -eq 0x47 -and $sig[4] -eq 0x0D -and $sig[5] -eq 0x0A -and $sig[6] -eq 0x1A -and $sig[7] -eq 0x0A)) { $badShots += $need }
    }
    catch { $badShots += $need }
}
if ($badShots.Count -gt 0) {
    Write-Output ('ERROR=bad_shot ' + ($badShots -join ','))
    Write-Output 'LOCK=L1 state=SKIP reason=bad_shot detail=-1'
    Write-Output 'LOCK=L2 state=SKIP reason=bad_shot detail=-1'
    Write-Output 'LOCK=L3 state=SKIP reason=bad_shot detail=-1'
    Write-Output 'UI_LOCKS=FAIL passed=0 failed=0 skipped=3'
    exit 2
}

# ── 像素缓冲（LockBits → byte[]，BGRA，下标 = y*Stride + x*4）────────────────
function New-BitmapBuffer([string]$Path) {
    $bmp = [System.Drawing.Bitmap]::new($Path)
    try {
        $w = $bmp.Width; $h = $bmp.Height
        $rect = [System.Drawing.Rectangle]::new(0, 0, $w, $h)
        $data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
        try {
            if ($data.Stride -lt 0) { throw ('negative stride not supported: ' + $Path) }
            $stride = $data.Stride
            $bytes = New-Object byte[] ($stride * $h)
            [System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $bytes, 0, $bytes.Length)
        }
        finally { $bmp.UnlockBits($data) }
    }
    finally { $bmp.Dispose() }
    return [pscustomobject]@{ W = $w; H = $h; Stride = $stride; Buf = $bytes }
}

function Get-PixelHex($Img, [int]$x, [int]$y) {
    $i = $y * $Img.Stride + $x * 4
    return ('#{0:x2}{1:x2}{2:x2}' -f [int]$Img.Buf[$i + 2], [int]$Img.Buf[$i + 1], [int]$Img.Buf[$i])
}

# 页面底色 = 全图模态色（2px 步长采样）。只给 L1（设置页）用：设置页卡片是细线不是填充，
# 底色必然占绝对多数；主页被卡片铺满时模态色＝卡片色，L2/L3 因此不依赖它。
function Get-ModalBg($Img) {
    $hist = @{}
    $w = $Img.W; $h = $Img.H; $stride = $Img.Stride; $bytes = $Img.Buf
    for ($y = 0; $y -lt $h; $y += 2) {
        $rowBase = $y * $stride
        for ($x = 0; $x -lt $w; $x += 2) {
            $i = $rowBase + $x * 4
            $key = ([int]$bytes[$i + 2] -shl 16) -bor ([int]$bytes[$i + 1] -shl 8) -bor [int]$bytes[$i]
            if ($hist.ContainsKey($key)) { $hist[$key] = $hist[$key] + 1 } else { $hist[$key] = 1 }
        }
    }
    $bestKey = -1; $bestCount = -1
    foreach ($k in $hist.Keys) { if ($hist[$k] -gt $bestCount) { $bestCount = $hist[$k]; $bestKey = $k } }
    return [pscustomobject]@{
        Key = $bestKey
        R   = [int](($bestKey -shr 16) -band 0xff)
        G   = [int](($bestKey -shr 8) -band 0xff)
        B   = [int]($bestKey -band 0xff)
        Hex = ('#{0:x2}{1:x2}{2:x2}' -f [int](($bestKey -shr 16) -band 0xff), [int](($bestKey -shr 8) -band 0xff), [int]($bestKey -band 0xff))
    }
}

# 某列在给定 y 区间的模态色（主页用它取"视口外底色"：x=2 永远在卡片左侧留白里）
function Get-ColModal($Img, [int]$X, [int]$YFrom, [int]$YTo) {
    $hist = @{}
    $stride = $Img.Stride; $bytes = $Img.Buf
    $yEnd = [Math]::Min($YTo, $Img.H - 1)
    for ($y = [Math]::Max(0, $YFrom); $y -le $yEnd; $y++) {
        $i = $y * $stride + $X * 4
        $key = ([int]$bytes[$i + 2] -shl 16) -bor ([int]$bytes[$i + 1] -shl 8) -bor [int]$bytes[$i]
        if ($hist.ContainsKey($key)) { $hist[$key] = $hist[$key] + 1 } else { $hist[$key] = 1 }
    }
    $bestKey = -1; $bestCount = -1
    foreach ($k in $hist.Keys) { if ($hist[$k] -gt $bestCount) { $bestCount = $hist[$k]; $bestKey = $k } }
    return [pscustomobject]@{ R = [int](($bestKey -shr 16) -band 0xff); G = [int](($bestKey -shr 8) -band 0xff); B = [int]($bestKey -band 0xff) }
}

function New-InkMask($Img, $Bg, [int]$InkTol) {
    $w = $Img.W; $h = $Img.H; $stride = $Img.Stride; $bytes = $Img.Buf
    $mask = New-Object byte[] ($w * $h)
    $bgR = $Bg.R; $bgG = $Bg.G; $bgB = $Bg.B
    for ($y = 0; $y -lt $h; $y++) {
        $rowBase = $y * $stride; $maskBase = $y * $w
        for ($x = 0; $x -lt $w; $x++) {
            $i = $rowBase + $x * 4
            if ([Math]::Abs([int]$bytes[$i + 2] - $bgR) -gt $InkTol) { $mask[$maskBase + $x] = 1; continue }
            if ([Math]::Abs([int]$bytes[$i + 1] - $bgG) -gt $InkTol) { $mask[$maskBase + $x] = 1; continue }
            if ([Math]::Abs([int]$bytes[$i] - $bgB) -gt $InkTol) { $mask[$maskBase + $x] = 1 }
        }
    }
    return $mask
}

function Get-RowLongestRun($Mask, [int]$W, [int]$Y) {
    $base = $Y * $W
    $best = 0; $run = 0; $start = -1; $bestStart = -1
    for ($x = 0; $x -lt $W; $x++) {
        if ($Mask[$base + $x] -ne 0) {
            if ($run -eq 0) { $start = $x }
            $run++
            if ($run -gt $best) { $best = $run; $bestStart = $start }
        }
        else { $run = 0 }
    }
    return @($best, $bestStart)
}

function Get-ColLongestRun($Mask, [int]$W, [int]$X, [int]$Y0, [int]$Y1) {
    $best = 0; $run = 0; $start = -1; $bestStart = -1
    for ($y = $Y0; $y -le $Y1; $y++) {
        if ($Mask[$y * $W + $X] -ne 0) {
            if ($run -eq 0) { $start = $y }
            $run++
            if ($run -gt $best) { $best = $run; $bestStart = $start }
        }
        else { $run = 0 }
    }
    return @($best, $bestStart)
}

# 页头分隔线：窗口内「整行连续墨迹 ≥ MinFrac×图宽」的行。
#   -TakeLast 取最靠下的一条；否则取第一条。
function Find-SeparatorRow($Mask, [int]$W, [int]$H, [int]$YFrom, [int]$YTo, [switch]$TakeLast, [double]$MinFrac = 0.90) {
    $yEnd = [Math]::Min($YTo, $H - 1)
    $found = -1
    for ($y = $YFrom; $y -le $yEnd; $y++) {
        $r = Get-RowLongestRun $Mask $W $y
        if ($r[0] -ge [int]($MinFrac * $W)) {
            if (-not $TakeLast) { return $y }
            $found = $y
        }
    }
    return $found
}

# 底部启停条顶边：y ≥ 0.70H 起、行内 primary 色占比 ≥60% 的第一行（找不到 −1）
function Find-StopBarTop($Img) {
    $w = $Img.W; $h = $Img.H; $stride = $Img.Stride; $bytes = $Img.Buf
    $r0 = $script:BarRgb[0]; $g0 = $script:BarRgb[1]; $b0 = $script:BarRgb[2]
    $tol = $script:BarTol
    for ($y = [int]($h * 0.70); $y -lt $h; $y++) {
        $rowBase = $y * $stride
        $hit = 0; $tot = 0
        for ($x = 8; $x -le ($w - 9); $x++) {
            $i = $rowBase + $x * 4; $tot++
            if ([Math]::Abs([int]$bytes[$i + 2] - $r0) -le $tol -and [Math]::Abs([int]$bytes[$i + 1] - $g0) -le $tol -and [Math]::Abs([int]$bytes[$i] - $b0) -le $tol) { $hit++ }
        }
        if ($tot -gt 0 -and $hit -ge [int]($tot * 0.60)) { return $y }
    }
    return -1
}

# ══ 卡片带检测（主页请求卡片）══════════════════════════════════════════════
# 为什么不用「卡片色占行 ≥70%」：卡片里的 host Tag 一旦超宽（正是问题②要抓的状态），
# 该彩色块会吃掉大半行宽，使卡片色的最长连续段跌破 70%，卡片本身被漏检（文档 §2.4.3 已承认这个盲区）。
# 改用「卡左缘贴视口内边」的结构特征：x=8..9 是卡片色 ⇒ 该行属于卡。
# 只用左缘、不要求右缘到视口：问题④ 修复后卡右缘会从 441 缩到 429，带右缘判据的锁在修复后会失效。
# 卡片色：沿 x=9 一列做「游程加权众数」——卡片是 ≥18 行的长游程，卡片之间只有 4px 间隔
# （status.rs:312 item_spacing.y=4），长游程总行数远大于页底色。
function Get-CardBands($Img, [int]$YFrom, [int]$YTo) {
    $w = $Img.W; $h = $Img.H; $stride = $Img.Stride; $bytes = $Img.Buf
    $yEnd = [Math]::Min($YTo, $h - 1)
    if ($yEnd -le $YFrom) { return [pscustomobject]@{ ok = $false; color = '-'; bands = @() } }
    $probeX = 9
    $runTotals = @{}
    $curKey = -1; $curLen = 0
    for ($y = $YFrom; $y -le $yEnd; $y++) {
        $i = $y * $stride + $probeX * 4
        $key = ([int]$bytes[$i + 2] -shl 16) -bor ([int]$bytes[$i + 1] -shl 8) -bor [int]$bytes[$i]
        if ($key -eq $curKey) { $curLen++ }
        else {
            if ($curKey -ge 0 -and $curLen -ge 10) {
                if ($runTotals.ContainsKey($curKey)) { $runTotals[$curKey] = $runTotals[$curKey] + $curLen } else { $runTotals[$curKey] = $curLen }
            }
            $curKey = $key; $curLen = 1
        }
    }
    if ($curKey -ge 0 -and $curLen -ge 10) {
        if ($runTotals.ContainsKey($curKey)) { $runTotals[$curKey] = $runTotals[$curKey] + $curLen } else { $runTotals[$curKey] = $curLen }
    }
    if ($runTotals.Count -eq 0) { return [pscustomobject]@{ ok = $false; color = '-'; bands = @() } }
    $cardKey = -1; $cardCount = -1
    foreach ($k in $runTotals.Keys) { if ($runTotals[$k] -gt $cardCount) { $cardCount = $runTotals[$k]; $cardKey = $k } }
    $cardR = [int](($cardKey -shr 16) -band 0xff); $cardG = [int](($cardKey -shr 8) -band 0xff); $cardB = [int]($cardKey -band 0xff)

    $bands = New-Object System.Collections.ArrayList
    $runStartY = -1; $runLastY = -1
    for ($y = $YFrom; $y -le $yEnd; $y++) {
        $rowBase = $y * $stride
        # 左缘判据取 x=8..9：卡片左内边 10..11 常被 2px 强调竖条占掉，取那里会把所有卡都判掉。
        $leftHit = 0
        for ($x = 8; $x -le 9; $x++) {
            $i = $rowBase + $x * 4
            if ([Math]::Abs([int]$bytes[$i + 2] - $cardR) -le $Tol -and [Math]::Abs([int]$bytes[$i + 1] - $cardG) -le $Tol -and [Math]::Abs([int]$bytes[$i] - $cardB) -le $Tol) { $leftHit++ }
        }
        $isCard = ($leftHit -ge 2)
        if ($isCard) {
            if ($runStartY -lt 0) { $runStartY = $y }
            $runLastY = $y
        }
        elseif ($runStartY -ge 0) {
            if (($runLastY - $runStartY + 1) -ge 18) {
                [void]$bands.Add([pscustomobject]@{ Top = $runStartY; Bottom = $runLastY; Left = -1; Right = -1 })
            }
            $runStartY = -1
        }
    }
    if ($runStartY -ge 0 -and ($runLastY - $runStartY + 1) -ge 18) {
        [void]$bands.Add([pscustomobject]@{ Top = $runStartY; Bottom = $runLastY; Left = -1; Right = -1 })
    }
    foreach ($band in $bands) {
        $yMid = [int](($band.Top + $band.Bottom) / 2)
        $rowBase = $yMid * $stride
        $minX = 999999; $maxX = -1
        for ($x = 1; $x -lt ($w - 1); $x++) {
            $i = $rowBase + $x * 4
            if ([Math]::Abs([int]$bytes[$i + 2] - $cardR) -le $Tol -and [Math]::Abs([int]$bytes[$i + 1] - $cardG) -le $Tol -and [Math]::Abs([int]$bytes[$i] - $cardB) -le $Tol) {
                if ($x -lt $minX) { $minX = $x }
                if ($x -gt $maxX) { $maxX = $x }
            }
        }
        $band.Left = $minX; $band.Right = $maxX
    }
    return [pscustomobject]@{
        ok = ($bands.Count -gt 0); color = ('#{0:x2}{1:x2}{2:x2}' -f $cardR, $cardG, $cardB)
        cardR = $cardR; cardG = $cardG; cardB = $cardB; bands = @($bands)
    }
}

# ══ L1：问题① 设置页必须保留原版 1px 闭合描边（2026-12-13 判据反转，见文件头） ═══════
function Measure-Lock1([string]$Path) {
    $img = New-BitmapBuffer $Path
    $bg = Get-ModalBg $img
    $mask = New-InkMask $img $bg $Tol
    $w = $img.W; $h = $img.H
    $file = Split-Path $Path -Leaf

    # 内容带上界 = 页头分隔线（整宽 99% 的横线，设置页在 y≈67）+2；
    # 下界 = 底部启停条上沿 −2（避免把整条蓝色实块算成"标题条实块"）。
    $sepY = Find-SeparatorRow $mask $w $h 30 120 -MinFrac 0.99
    $bandTop = if ($sepY -ge 0) { $sepY + 2 } else { [int]($h * 0.10) }
    $barTop = Find-StopBarTop $img
    $bandBot = if ($barTop -gt 0) { $barTop - 2 } else { $h - 1 }

    # ① 竖细线：列内连续墨迹 ≥60 行、外侧列 ≥80% 是底色（＝脱开背景的细线而非填充块边缘）
    $vCands = New-Object System.Collections.ArrayList
    for ($x = 1; $x -lt ($w - 1); $x++) {
        $r = Get-ColLongestRun $mask $w $x $bandTop $bandBot
        if ($r[0] -lt 60) { continue }
        $y0 = $r[1]; $y1 = $r[1] + $r[0] - 1
        $rows = $y1 - $y0 + 1
        $outBg = 0; $inBg = 0
        for ($y = $y0; $y -le $y1; $y++) {
            if ($mask[$y * $w + ($x - 1)] -eq 0) { $outBg++ }
            if ($mask[$y * $w + ($x + 1)] -eq 0) { $inBg++ }
        }
        if (($outBg / $rows) -lt 0.80) { continue }
        [void]$vCands.Add([pscustomobject]@{ X = $x; Y0 = $y0; Y1 = $y1; Len = $r[0] })
    }
    $vLines = New-Object System.Collections.ArrayList
    foreach ($c in $vCands) {
        $merged = $false
        if ($vLines.Count -gt 0) {
            $last = $vLines[$vLines.Count - 1]
            $ov1 = [Math]::Max($last.Y0, $c.Y0); $ov2 = [Math]::Min($last.Y1, $c.Y1)
            $ov = if ($ov2 -ge $ov1) { $ov2 - $ov1 + 1 } else { 0 }
            $minLen = [Math]::Min($last.Len, $c.Len)
            if ($c.X -eq ($last.X1 + 1) -and $minLen -gt 0 -and ($ov / $minLen) -ge 0.80) {
                $last.X1 = $c.X
                $last.Y0 = [Math]::Min($last.Y0, $c.Y0); $last.Y1 = [Math]::Max($last.Y1, $c.Y1)
                $last.Len = [Math]::Max($last.Len, $c.Len)
                $merged = $true
            }
        }
        if (-not $merged) { [void]$vLines.Add([pscustomobject]@{ X0 = $c.X; X1 = $c.X; Y0 = $c.Y0; Y1 = $c.Y1; Len = $c.Len }) }
    }
    $thinVLines = @($vLines | Where-Object { ($_.X1 - $_.X0 + 1) -le 3 })

    # ②③ 左右配对 + 上下闭合 ⇒ 一圈
    $rings = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $thinVLines.Count; $i++) {
        for ($j = $i + 1; $j -lt $thinVLines.Count; $j++) {
            $a = $thinVLines[$i]; $b = $thinVLines[$j]
            if ($b.X0 -le $a.X1) { continue }
            if ([Math]::Abs($a.Y0 - $b.Y0) -gt 3) { continue }
            if ([Math]::Abs($a.Y1 - $b.Y1) -gt 3) { continue }
            $xa = $a.X1 + 2; $xb = $b.X0 - 2
            if ($xb -le $xa) { continue }
            if (($b.X0 - $a.X1) -lt 300) { continue }
            if (([Math]::Min($a.Y1, $b.Y1) - [Math]::Max($a.Y0, $b.Y0)) -lt 60) { continue }
            $need = [int](0.90 * ($xb - $xa + 1))
            $yT = -1; $yB = -1
            $yNearT = [Math]::Max($a.Y0, $b.Y0); $yNearB = [Math]::Min($a.Y1, $b.Y1)
            for ($y = [Math]::Max($bandTop, $yNearT - 3); $y -le [Math]::Min($bandBot, $yNearT + 1); $y++) {
                $hit = 0; $base = $y * $w
                for ($x = $xa; $x -le $xb; $x++) { if ($mask[$base + $x] -ne 0) { $hit++ } }
                if ($hit -ge $need) { $yT = $y; break }
            }
            if ($yT -lt 0) { continue }
            for ($y = [Math]::Max($bandTop, $yNearB - 1); $y -le [Math]::Min($bandBot, $yNearB + 3); $y++) {
                $hit = 0; $base = $y * $w
                for ($x = $xa; $x -le $xb; $x++) { if ($mask[$base + $x] -ne 0) { $hit++ } }
                if ($hit -ge $need) { $yB = $y; break }
            }
            if ($yB -lt 0) { continue }
            [void]$rings.Add([pscustomobject]@{
                    X0 = $a.X0; X1 = $b.X1; Y0 = $yT; Y1 = $yB
                    Edge = (Get-PixelHex $img $a.X0 ([int](($yT + $yB) / 2)))
                })
        }
    }

    # 标题条实块：行覆盖 ≥90% 且连续高 ≥ TitleBarMinH、宽 ≥300（文档口径的实块；不是描边）
    $sRows = New-Object System.Collections.Generic.List[int]
    for ($y = $bandTop; $y -le $bandBot; $y++) {
        $hit = 0; $tot = 0; $base = $y * $w
        for ($x = 8; $x -le ($w - 9); $x++) { $tot++; if ($mask[$base + $x] -ne 0) { $hit++ } }
        if ($tot -gt 0 -and $hit -ge [int](0.90 * $tot)) { $sRows.Add($y) }
    }
    $blockCount = 0; $blockW = 0; $runStart = -1; $runLast = -1
    foreach ($y in $sRows) {
        if ($runStart -lt 0) { $runStart = $y; $runLast = $y }
        elseif ($y -eq ($runLast + 1)) { $runLast = $y }
        else {
            if (($runLast - $runStart + 1) -ge $script:TitleBarMinH) {
                $r = Get-RowLongestRun $mask $w ([int](($runStart + $runLast) / 2))
                if ($r[0] -ge $script:TitleBarMinW) { $blockCount++; if ($r[0] -gt $blockW) { $blockW = $r[0] } }
            }
            $runStart = $y; $runLast = $y
        }
    }
    if ($runStart -ge 0 -and ($runLast - $runStart + 1) -ge $script:TitleBarMinH) {
        $r = Get-RowLongestRun $mask $w ([int](($runStart + $runLast) / 2))
        if ($r[0] -ge $script:TitleBarMinW) { $blockCount++; if ($r[0] -gt $blockW) { $blockW = $r[0] } }
    }

    $ringDesc = '-'; $edgeDesc = '-'
    if ($rings.Count -gt 0) {
        $r0 = $rings[0]
        $ringDesc = ($r0.X0.ToString() + '..' + $r0.X1.ToString() + ',' + $r0.Y0.ToString() + '..' + $r0.Y1.ToString())
        $edgeDesc = $r0.Edge
    }
    return [pscustomobject]@{
        file = $file; bg = $bg.Hex; w = $w; h = $h; band = ($bandTop.ToString() + '..' + $bandBot.ToString())
        thin_vlines = $thinVLines.Count; rings = $rings.Count; blocks = $blockCount; block_w = $blockW
        ring = $ringDesc; edge = $edgeDesc
    }
}

# ══ L2：问题② 主页卡片徽标行（host Tag）不溢出/不被裁/单行 ═══════════════════
function Measure-Lock2([string]$Path, [int]$RightInset) {
    $img = New-BitmapBuffer $Path
    $w = $img.W; $h = $img.H; $stride = $img.Stride; $bytes = $img.Buf
    $file = Split-Path $Path -Leaf
    $contentRight = $w - $RightInset       # 441
    $inkLimit = $contentRight - 8          # 433（§2.4：墨迹不越卡内边距）
    $rowWidthLimit = 417                   # §2.3①：卡片内容宽 = 433 − 16
    $tagWidthLimit = 180                   # §2.3②：任一 Tag 宽 ≤180
    $tagHMin = 14; $tagHMax = 24           # tag(): font 11 + pad 2×2 ≈ 17px；换行会破 24
    $gapNeed = 8                           # §2.3③：右侧组与 host Tag ≥8px

    $cards = Get-CardBands $img ([int]($h * 0.09)) ([int]($h * 0.92))
    if (-not $cards.ok) {
        return [pscustomobject]@{ file = $file; state = 'SKIP'; reason = 'no_card_band'; cards = 0; tag_w = -1; tag_h = -1; ink_right = -1; ink_limit = $inkLimit; row_w = -1; gap = -1; detail = '' }
    }

    # 视口外底色：x=2 这一列永远在卡片左侧留白里（卡左缘=8），用它的模态色把"卡外背景"从墨迹里剔掉，
    # 否则问题④ 修复后卡右缘缩到 429，430..441 的底色会被当成溢出墨迹（合成图实测 439 假红线）。
    $homeBg = Get-ColModal $img 2 ([int]($h * 0.09)) ([int]($h * 0.92))

    $violations = New-Object System.Collections.ArrayList
    $maxTagW = -1; $maxTagH = -1; $maxInk = -1; $maxRowW = -1; $minGap = 99999
    foreach ($band in $cards.bands) {
        $top = $band.Top; $bot = $band.Bottom
        $yA = $top + 3; $yB = $bot - 3
        if ($yB -le $yA) { continue }
        $leftStart = if ($band.Left -gt 0) { $band.Left } else { 8 }
        # 行内「非卡片色」列剖面（用于最右墨迹与分簇）
        $inkCol = New-Object byte[] $w
        for ($y = $yA; $y -le $yB; $y++) {
            $rowBase = $y * $stride
            for ($x = 0; $x -lt $w; $x++) {
                $i = $rowBase + $x * 4
                $r = [int]$bytes[$i + 2]; $g = [int]$bytes[$i + 1]; $b = [int]$bytes[$i]
                $isCard = ([Math]::Abs($r - $cards.cardR) -le $Tol -and [Math]::Abs($g - $cards.cardG) -le $Tol -and [Math]::Abs($b - $cards.cardB) -le $Tol)
                $isBg = ([Math]::Abs($r - $homeBg.R) -le $Tol -and [Math]::Abs($g - $homeBg.G) -le $Tol -and [Math]::Abs($b - $homeBg.B) -le $Tol)
                if (-not $isCard -and -not $isBg) { $inkCol[$x] = 1 }
            }
        }
        # 徽标(pill)：带内彩色像素包围盒（跳过卡左侧 5px 的强调竖条）
        $px0 = 999999; $px1 = -1; $py0 = 999999; $py1 = -1
        for ($y = $yA; $y -le $yB; $y++) {
            $rowBase = $y * $stride
            for ($x = ($leftStart + 5); $x -le [Math]::Min(($contentRight - 2), ($leftStart + 400)); $x++) {
                $i = $rowBase + $x * 4
                $b = [int]$bytes[$i]; $g = [int]$bytes[$i + 1]; $r = [int]$bytes[$i + 2]
                $mx = [Math]::Max($r, [Math]::Max($g, $b)); $mn = [Math]::Min($r, [Math]::Min($g, $b))
                if (($mx - $mn) -ge $script:ChromaThreshold) {
                    if ($x -lt $px0) { $px0 = $x }; if ($x -gt $px1) { $px1 = $x }
                    if ($y -lt $py0) { $py0 = $y }; if ($y -gt $py1) { $py1 = $y }
                }
            }
        }
        if ($px1 -lt 0) { [void]$violations.Add('no_tag'); continue }
        $tagW = $px1 - $px0 + 1; $tagH = $py1 - $py0 + 1
        if ($tagW -gt $maxTagW) { $maxTagW = $tagW }
        if ($tagH -gt $maxTagH) { $maxTagH = $tagH }
        # 最右墨迹（排除最右 2px：圆角/浮条边缘不算墨迹）
        $inkRight = -1
        for ($x = ($contentRight - 2); $x -ge 0; $x--) { if ($inkCol[$x] -ne 0) { $inkRight = $x; break } }
        if ($inkRight -gt $maxInk) { $maxInk = $inkRight }
        # 分簇（间隔 ≥6px 断开）→ 最后两簇的间隙 = 右侧组与 host Tag 的距离
        $clusters = New-Object System.Collections.ArrayList
        $inRun = $false; $runS = -1; $lastHit = -1
        for ($x = 0; $x -lt $w; $x++) {
            if ($inkCol[$x] -ne 0) {
                if (-not $inRun) { $runS = $x; $inRun = $true }
                $lastHit = $x
            }
            elseif ($inRun -and ($x - $lastHit) -gt 6) {
                [void]$clusters.Add([pscustomobject]@{ L = $runS; R = $lastHit }); $inRun = $false
            }
        }
        if ($inRun) { [void]$clusters.Add([pscustomobject]@{ L = $runS; R = $lastHit }) }
        $gap = -1
        if ($clusters.Count -ge 2) {
            $a = $clusters[$clusters.Count - 2]; $b = $clusters[$clusters.Count - 1]
            $gap = $b.L - $a.R
            if ($gap -lt $minGap) { $minGap = $gap }
            if ($gap -lt $gapNeed) { [void]$violations.Add('right_group_gap') }
        }
        # 内容宽 = 最右墨迹 − 卡左内边（inclusive 计数不加 1：左右都在边内，跨度即宽度）
        $rowW = if ($inkRight -ge 0) { $inkRight - ($leftStart + 8) } else { -1 }
        if ($rowW -gt $maxRowW) { $maxRowW = $rowW }
        if ($tagW -gt $tagWidthLimit) { [void]$violations.Add('tag_too_wide') }
        if ($tagH -lt $tagHMin -or $tagH -gt $tagHMax) { [void]$violations.Add('tag_row_height') }
        if ($py0 -le $top -or $py1 -ge $bot) { [void]$violations.Add('tag_clipped') }
        if ($inkRight -gt $inkLimit) { [void]$violations.Add('ink_overflow') }
        if ($rowW -gt $rowWidthLimit) { [void]$violations.Add('row_too_wide') }
    }
    if ($minGap -eq 99999) { $minGap = -1 }
    $state = if ($violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
    $detail = ('cards=' + $cards.bands.Count + ' tag_w=' + $maxTagW + ' tag_h=' + $maxTagH + ' ink=' + $maxInk + ' row_w=' + $maxRowW + ' gap=' + $minGap)
    return [pscustomobject]@{
        file = $file; state = $state; reason = ''; cards = $cards.bands.Count
        tag_w = $maxTagW; tag_h = $maxTagH; ink_right = $maxInk; ink_limit = $inkLimit
        row_w = $maxRowW; row_w_limit = $rowWidthLimit; gap = $minGap; card_color = $cards.color
        violations = @($violations | Select-Object -Unique); detail = $detail
    }
}

# ══ L3：问题④ 卡片右缘 ≤429（给浮条让位）；浮条可见时再验 ≥4px 间隙 ═══════════
function Measure-Lock3([string]$Path, [string]$ScrollPath, [string]$Theme, [int]$RightInset) {
    $img = New-BitmapBuffer $Path
    $w = $img.W; $h = $img.H
    $file = Split-Path $Path -Leaf
    $contentRight = $w - $RightInset     # 441
    $cardRightLimit = $contentRight - 12 # 429（§4.3①：441 − 8 − 4）
    $gapNeed = 4                         # §4.3②

    $cards = Get-CardBands $img ([int]($h * 0.09)) ([int]($h * 0.92))
    if (-not $cards.ok) {
        return [pscustomobject]@{ file = $file; state = 'SKIP'; reason = 'no_card_band'; card_right = -1; card_right_limit = $cardRightLimit; bar = 'absent'; bar_left = -1; gap = -1; cards = 0; violations = @() }
    }
    $cardRight = 0
    foreach ($band in $cards.bands) { if ($band.Right -gt $cardRight) { $cardRight = $band.Right } }

    # 浮条（可选副断言）：色 #8b8b8b（浅）/#9f9f9f（深），要求某列有 ≥40 行连续命中。
    # 浮条只在悬停/滚动时显形，静态截图常抓不到 ⇒ bar=absent（事实写进输出，不判 PASS 也不判 FAIL）。
    $barLeft = -1; $barState = 'absent'
    if (-not [string]::IsNullOrWhiteSpace($ScrollPath) -and (Test-Path -LiteralPath $ScrollPath)) {
        $simg = New-BitmapBuffer $ScrollPath
        $sv = if ($Theme -eq 'dark') { $script:ScrollHex['dark'] } else { $script:ScrollHex['light'] }
        $bestX = -1; $bestCnt = 0
        for ($x = [Math]::Max(0, $contentRight - 24); $x -lt $simg.W; $x++) {
            $cnt = 0; $runBest = 0; $run = 0
            for ($y = 60; $y -lt ($simg.H - 60); $y++) {
                $i = $y * $simg.Stride + $x * 4
                $b = [int]$simg.Buf[$i]; $g = [int]$simg.Buf[$i + 1]; $r = [int]$simg.Buf[$i + 2]
                if ([Math]::Abs($r - $sv) -le $script:ScrollTol -and [Math]::Abs($g - $sv) -le $script:ScrollTol -and [Math]::Abs($b - $sv) -le $script:ScrollTol) { $cnt++; $run++; if ($run -gt $runBest) { $runBest = $run } }
                else { $run = 0 }
            }
            if ($runBest -ge 40 -and $cnt -gt $bestCnt) { $bestCnt = $cnt; $bestX = $x }
        }
        if ($bestX -ge 0) { $barLeft = $bestX; $barState = 'visible' }
    }

    $violations = New-Object System.Collections.ArrayList
    if ($cardRight -gt $cardRightLimit) { [void]$violations.Add('card_right_over_limit') }
    $gap = if ($barLeft -ge 0) { $barLeft - $cardRight } else { -1 }
    if ($barState -eq 'visible' -and $gap -lt $gapNeed) { [void]$violations.Add('bar_gap_too_small') }
    $state = if ($violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
    return [pscustomobject]@{
        file = $file; state = $state; reason = ''; cards = $cards.bands.Count
        card_right = $cardRight; card_right_limit = $cardRightLimit
        bar = $barState; bar_left = $barLeft; gap = $gap; violations = @($violations)
    }
}

# ══ 执行 ══════════════════════════════════════════════════════════════════
$lockResults = New-Object System.Collections.ArrayList
$detailLines = New-Object System.Collections.ArrayList
$themes = @('light', 'dark')
Write-Output ('SHOTS=' + $ShotsDir)

# ── L1：问题① 设置页闭合描边 ──
$l1Expected = @($themes | ForEach-Object { $_ + '-3-settings.png' })
$l1Missing = @($l1Expected | Where-Object { -not (Test-Path -LiteralPath (Join-Path $ShotsDir $_)) })
if ($l1Missing.Count -gt 0) {
    [void]$lockResults.Add([pscustomobject]@{ id = 'L1'; title = 'settings_closed_stroke'; state = 'SKIP'; detail = -1; reason = 'no_shot'; missing = $l1Missing; shots = @() })
    [void]$detailLines.Add('DETAIL L1 state=SKIP reason=no_shot missing=' + ($l1Missing -join ','))
    Write-Output ('LOCK=L1 state=SKIP reason=no_shot detail=-1 missing=' + ($l1Missing -join ','))
    $script:ExitCode = 2
}
else {
    $shotsL1 = New-Object System.Collections.ArrayList
    $ringSum = 0; $blockMin = 999999; $bad = 0; $ringDesc = '-'; $edgeDesc = '-'
    # 2026-12-13 判据反转（supersede）：原「rings>0 ⇒ FAIL（要求去边）」→ 现「rings < $minRings ⇒ FAIL」。
    # 依据 docs\UI_GUARD_20261213.md ② 与 Go 原图 13-settings-light-restored.png：这圈描边是原版特征，不许再删。
    # 每主题 ≥1 圈：实测 670 高视口下亮/暗各 1 圈（应用分区蓝框闭合；高级分区橙框下边界在视口外），合计 2。
    # 失效条件：若重新裁决「去边」并真正落到 ui/mod.rs 的 painter.rect，把 $minRings 改回 0 并反转比较方向。
    $minRings = 1
    foreach ($th in $themes) {
        $r = Measure-Lock1 (Join-Path $ShotsDir ($th + '-3-settings.png'))
        [void]$shotsL1.Add($r)
        $ringSum += $r.rings
        if ($r.blocks -lt $blockMin) { $blockMin = $r.blocks }
        if ($r.rings -lt $minRings -or $r.blocks -lt 1) {
            $bad++
            if ($ringDesc -eq '-' -and $r.ring -ne '-') { $ringDesc = $r.ring; $edgeDesc = $r.edge }
            $why = if ($r.rings -lt $minRings) { 'missing_stroke' } else { 'titlebar_missing' }
            [void]$detailLines.Add(('DETAIL L1 file=' + $r.file + ' state=FAIL why=' + $why + ' rings=' + $r.rings + ' expect_min=' + $minRings + ' blocks=' + $r.blocks + ' block_w=' + $r.block_w + ' ring=' + $r.ring + ' edge=' + $r.edge + ' bg=' + $r.bg + ' band=' + $r.band))
        }
        else { [void]$detailLines.Add(('DETAIL L1 file=' + $r.file + ' state=PASS rings=' + $r.rings + ' blocks=' + $r.blocks + ' block_w=' + $r.block_w + ' ring=' + $r.ring + ' edge=' + $r.edge + ' bg=' + $r.bg)) }
    }
    $state = if ($bad -eq 0) { 'PASS' } else { 'FAIL' }
    [void]$lockResults.Add([pscustomobject]@{ id = 'L1'; title = 'settings_closed_stroke'; state = $state; detail = $ringSum; reason = ''; rings = $ringSum; blocks = $blockMin; ring = $ringDesc; edge = $edgeDesc; shots = @($shotsL1) })
    Write-Output ('LOCK=L1 state=' + $state + ' detail=' + $ringSum + ' rings=' + $ringSum + ' blocks=' + $blockMin + ' ring=' + $ringDesc + ' edge=' + $edgeDesc)
    if ($state -eq 'FAIL') { $script:ExitCode = 1 }
}

# ── L2：问题② 徽标行 ──
$l2Expected = @($themes | ForEach-Object { $_ + '-runtime-home.png' })
$l2Missing = @($l2Expected | Where-Object { -not (Test-Path -LiteralPath (Join-Path $ShotsDir $_)) })
if ($l2Missing.Count -gt 0) {
    [void]$lockResults.Add([pscustomobject]@{ id = 'L2'; title = 'home_tag_row_nowrap'; state = 'SKIP'; detail = -1; reason = 'no_shot'; missing = $l2Missing; shots = @() })
    [void]$detailLines.Add('DETAIL L2 state=SKIP reason=no_shot missing=' + ($l2Missing -join ','))
    Write-Output ('LOCK=L2 state=SKIP reason=no_shot detail=-1 missing=' + ($l2Missing -join ','))
    $script:ExitCode = 2
}
else {
    $shotsL2 = New-Object System.Collections.ArrayList
    $violTotal = 0; $maxTagW = -1; $maxTagH = -1; $maxInk = -1; $maxRowW = -1; $minGap = -1; $skipped = 0
    foreach ($th in $themes) {
        $r = Measure-Lock2 (Join-Path $ShotsDir ($th + '-runtime-home.png')) $ContentRightInset
        [void]$shotsL2.Add($r)
        if ($r.state -eq 'SKIP') { $skipped++; [void]$detailLines.Add(('DETAIL L2 file=' + $r.file + ' state=SKIP reason=' + $r.reason)); continue }
        if ($r.state -eq 'FAIL') { $violTotal += $r.violations.Count }
        if ($r.tag_w -gt $maxTagW) { $maxTagW = $r.tag_w }
        if ($r.tag_h -gt $maxTagH) { $maxTagH = $r.tag_h }
        if ($r.ink_right -gt $maxInk) { $maxInk = $r.ink_right }
        if ($r.row_w -gt $maxRowW) { $maxRowW = $r.row_w }
        if ($r.gap -gt 0 -and ($minGap -lt 0 -or $r.gap -lt $minGap)) { $minGap = $r.gap }
        if ($r.state -ne 'PASS') {
            [void]$detailLines.Add(('DETAIL L2 file=' + $r.file + ' state=' + $r.state + ' ' + $r.detail + ' limits(w=' + 180 + ',ink=' + $r.ink_limit + ',row=' + $r.row_w_limit + ',gap=' + 8 + ') violations=' + ($r.violations -join '+') + ' card_color=' + $r.card_color))
        }
    }
    if ($skipped -gt 0) {
        [void]$lockResults.Add([pscustomobject]@{ id = 'L2'; title = 'home_tag_row_nowrap'; state = 'SKIP'; detail = -1; reason = 'no_card_band'; missing = @(); shots = @($shotsL2) })
        Write-Output 'LOCK=L2 state=SKIP reason=no_card_band detail=-1'
        $script:ExitCode = 2
    }
    else {
        $state = if ($violTotal -eq 0) { 'PASS' } else { 'FAIL' }
        [void]$lockResults.Add([pscustomobject]@{ id = 'L2'; title = 'home_tag_row_nowrap'; state = $state; detail = $maxTagW; reason = ''; tag_w = $maxTagW; tag_h = $maxTagH; ink_right = $maxInk; row_w = $maxRowW; gap = $minGap; violations = $violTotal; shots = @($shotsL2) })
        Write-Output ('LOCK=L2 state=' + $state + ' detail=' + $maxTagW + ' tag_w=' + $maxTagW + ' tag_h=' + $maxTagH + ' ink=' + $maxInk + ' row_w=' + $maxRowW + ' gap=' + $minGap + ' limit_w=180 limit_ink=433')
        if ($state -eq 'FAIL') { $script:ExitCode = 1 }
    }
}

# ── L3：问题④ 卡片压滚动条 ──
$l3Expected = @($themes | ForEach-Object { $_ + '-runtime-home.png' })
$l3Missing = @($l3Expected | Where-Object { -not (Test-Path -LiteralPath (Join-Path $ShotsDir $_)) })
if ($l3Missing.Count -gt 0) {
    [void]$lockResults.Add([pscustomobject]@{ id = 'L3'; title = 'card_vs_scrollbar'; state = 'SKIP'; detail = -1; reason = 'no_shot'; missing = $l3Missing; shots = @() })
    [void]$detailLines.Add('DETAIL L3 state=SKIP reason=no_shot missing=' + ($l3Missing -join ','))
    Write-Output ('LOCK=L3 state=SKIP reason=no_shot detail=-1 missing=' + ($l3Missing -join ','))
    $script:ExitCode = 2
}
else {
    $shotsL3 = New-Object System.Collections.ArrayList
    $violTotal = 0; $cardRightMax = -1; $limitVal = -1; $skipped = 0; $barStates = @()
    foreach ($th in $themes) {
        $r = Measure-Lock3 (Join-Path $ShotsDir ($th + '-runtime-home.png')) (Join-Path $ShotsDir ($th + '-runtime-scrolled.png')) $th $ContentRightInset
        [void]$shotsL3.Add($r)
        if ($r.state -eq 'SKIP') { $skipped++; [void]$detailLines.Add(('DETAIL L3 file=' + $r.file + ' state=SKIP reason=' + $r.reason)); continue }
        if ($r.state -eq 'FAIL') { $violTotal += $r.violations.Count }
        if ($r.card_right -gt $cardRightMax) { $cardRightMax = $r.card_right }
        $limitVal = $r.card_right_limit
        $barStates += ($th + ':' + $r.bar + $(if ($r.bar_left -ge 0) { '@x=' + $r.bar_left + ' gap=' + $r.gap } else { '' }))
        if ($r.state -ne 'PASS') {
            [void]$detailLines.Add(('DETAIL L3 file=' + $r.file + ' state=' + $r.state + ' card_right=' + $r.card_right + ' limit=' + $r.card_right_limit + ' bar=' + $r.bar + ' bar_left=' + $r.bar_left + ' gap=' + $r.gap + ' violations=' + ($r.violations -join '+')))
        }
    }
    if ($skipped -gt 0) {
        [void]$lockResults.Add([pscustomobject]@{ id = 'L3'; title = 'card_vs_scrollbar'; state = 'SKIP'; detail = -1; reason = 'no_card_band'; missing = @(); shots = @($shotsL3) })
        Write-Output 'LOCK=L3 state=SKIP reason=no_card_band detail=-1'
        $script:ExitCode = 2
    }
    else {
        $state = if ($violTotal -eq 0) { 'PASS' } else { 'FAIL' }
        [void]$lockResults.Add([pscustomobject]@{ id = 'L3'; title = 'card_vs_scrollbar'; state = $state; detail = $cardRightMax; reason = ''; card_right = $cardRightMax; limit = $limitVal; bar = ($barStates -join ';'); violations = $violTotal; shots = @($shotsL3) })
        Write-Output ('LOCK=L3 state=' + $state + ' detail=' + $cardRightMax + ' card_right=' + $cardRightMax + ' limit=' + $limitVal + ' bar=' + ($barStates -join ';'))
        if ($state -eq 'FAIL') { $script:ExitCode = 1 }
    }
}

foreach ($line in $detailLines) { Write-Output $line }

$passed = @($lockResults | Where-Object { $_.state -eq 'PASS' }).Count
$failed = @($lockResults | Where-Object { $_.state -eq 'FAIL' }).Count
$skippedCount = @($lockResults | Where-Object { $_.state -eq 'SKIP' }).Count
$uiLocks = if ($failed -eq 0 -and $skippedCount -eq 0) { 'PASS' } else { 'FAIL' }

# 结果落盘（UTF-8 无 BOM）
$outFull = $Out
if (-not [System.IO.Path]::IsPathRooted($outFull)) { $outFull = Join-Path (Get-Location).Path $outFull }
$outDir = Split-Path -Parent $outFull
if (-not [string]::IsNullOrWhiteSpace($outDir) -and -not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
$report = [pscustomobject]@{
    script       = 'ui_layout_locks.ps1'
    generated_at = (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz')
    shots_dir    = $ShotsDir
    params       = [pscustomobject]@{ tol = $Tol; content_right_inset = $ContentRightInset; tag_width_limit = 180; row_width_limit = 417; ink_limit = 433; card_right_limit = 429; titlebar_min_h = $script:TitleBarMinH }
    locks        = @($lockResults)
    summary      = [pscustomobject]@{ passed = $passed; failed = $failed; skipped = $skippedCount; ui_locks = $uiLocks; exit_code = $script:ExitCode }
}
[System.IO.File]::WriteAllText($outFull, ($report | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))

Write-Output ('UI_LOCKS=' + $uiLocks + ' passed=' + $passed + ' failed=' + $failed + ' skipped=' + $skippedCount)
exit $script:ExitCode
