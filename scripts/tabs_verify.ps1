# theme=zen-plus-rs status=active date=2026-12-09
# 页签运行时验证（真实 release 二进制，不是静态看代码）：
#   启动 GUI → 枚举窗口 → 动态识别**顶部**页签（选中态＝页签底色填充块）→ 逐个点击切换
#   → 每个页签截图到 E:\zen-smoke\tabs-<ts>\tab-<n>-<名字>.png
#   → 每页做 8 项判定：切换生效 / 非空白 / 标题栏可见 / 页签栏完整 / 内容互异 / 进程存活 / 无 panic / 截图落盘
#   → 页签栏几何判定（顶部通栏四条硬断言，见下）→ 汇总 TABS=PASS|FAIL 并写 tabs-result.json。
# 页签清单以源码为准：crates/zen-gui/src/app.rs:42-58（Tab 枚举 + Tab::ALL）；
# 顶部页签栏渲染：app.rs:286-303（2026-12-12 起「只看左侧一小段、右侧空 158px」→「四格等宽铺满内容盒」）。
#
# 页签定位口径（2026-12-12 重写，**不自造算法**）：直接复用 scripts\theme_shots.ps1:646-674 的定位参数
#   ——扫描带 y=33..60（450x670 客户区；页签行本体 29..64）、墨迹阈值 0.30（低于它的底色块不算墨迹，
#   否则四槽连成一簇）、水平间隙 >14px 分簇、取每簇中心点击、点击 y=扫描带中线（= theme_shots 的 tabY=46）。
#   与 theme_shots 的唯一区别：**全宽扫描**——旧代码 `barRight = 宽×0.60`（≈270px）只扫左侧 60%，
#   改后「设置」落在 x=369..410 会被截掉，必然报"页签数不匹配"，该假设已删。
#   几何硬断言（改前 exe 必过不了，反证见 docs/TABS_REPORT.md）：
#     ① 页签簇数 = 4；② 四簇互不重叠（相邻簇间空白 ≥ 8px）；
#     ③ 最右簇右缘 ≤ 内容区右缘（客户区宽−1−内边距 8px），且「设置」选中帧的底色块右缘到窗口右缘
#        空白 ≤ 12px（改后 8px；改前 158px）；
#     ④ 四格等宽：每格被选中时底色块宽度差 ≤ 6px（改后 104×4；改前 60/86/60/60）。
#   点击 y 旧代码按"页签在底部"写死 `ClickY = 高−20`，2026-12-11 页签移到顶部后已失效，一并删除。
# 用法：pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\tabs_verify.ps1
#       [-Binary <exe>] [-OutRoot <dir>] [-SampleCfg <config.json>] [-SourceData <已下载列表的 data 目录>]
# 退出码：0=全部页签通过；1=有页签用例失败；2=环境不足（二进制缺失/窗口或页签识别失败）
#
# 点击方式（实测结论，见 docs\TABS_REPORT.md「点击方式标定」）：
#   只用 PostMessage(WM_LBUTTONDOWN) 不可靠：winit 在 WM_MOUSELEAVE 时发 CursorLeft
#   （winit-0.30.13/src/platform_impl/windows/event_loop.rs:1712），egui-winit 收到后把
#   pointer_pos 置 None（egui-winit-0.38.0/src/lib.rs:418-420），此后 MouseInput 因
#   `if let Some(pos) = self.pointer_pos_in_points`（同文件 :887）被整条丢弃。
#   所以主路径用真实 SendInput 点击（先把真实光标移到目标点：既让 winit 收到窗内 CursorMoved，
#   也复现真人操作），PostMessage 仅作最后一次兜底。
#   关闭用 `--quit`（关窗请求会被托盘拦下改成隐藏，见 app.rs 的 CancelClose 处理），兜底才强杀本脚本记录的 PID。
$ErrorActionPreference = 'Stop'

# ---------- 参数 ----------
$Binary = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe')
$OutRoot = 'E:\zen-smoke'
$SampleCfg = 'E:\zen-smoke\20261209-021543\cfg\config.json'
$SourceData = 'E:\zen-smoke\20261209-021543\data'
for ($i = 0; $i -lt $args.Count; $i++) {
    switch ($args[$i]) {
        '-Binary' { if ($i + 1 -lt $args.Count) { $Binary = $args[$i + 1] } }
        '-OutRoot' { if ($i + 1 -lt $args.Count) { $OutRoot = $args[$i + 1] } }
        '-SampleCfg' { if ($i + 1 -lt $args.Count) { $SampleCfg = $args[$i + 1] } }
        '-SourceData' { if ($i + 1 -lt $args.Count) { $SourceData = $args[$i + 1] } }
    }
}

# 页签清单：顺序/中英文名与 app.rs 的 `Tab::ALL` 完全一致。
# 2026-12-09 IA 改动：回到原版 4 页签（主页/过滤列表/规则/设置）；独立「日志」页签删除，
# 运行日志与请求日志降为主页内的二级入口（主页右上「查看全部日志」，快捷键 Ctrl+L）。
$Tabs = @(
    @{ N = 0; Zh = '主页'; En = 'Home' },
    @{ N = 1; Zh = '过滤列表'; En = 'Filters' },
    @{ N = 2; Zh = '规则'; En = 'Rules' },
    @{ N = 3; Zh = '设置'; En = 'Settings' }
)

# 判定阈值（按 450x670 客户区实测标定，见 docs/TABS_REPORT.md 的标定段；
#   2026-12-12 顶部页签栏布局下用 theme-20261212-124437 的 8 张真图复测，阈值不变：
#   HEADER_MIN=100  标题条（y 2..30）亮像素：暗 577 / 浅 12673。
#   BODY_MIN=300    内容区（y 36..h−30）亮像素：暗最小 9322（规则页）/ 浅最小 269249。
#   DIFF_MIN=2000   相邻页签内容区差异像素：暗最小 19963 / 浅最小 19803。
#   SHOT_MIN_BYTES=5000 截图文件大小下限；纯色图 PNG 约 2KB。
#   HEADING_MIN=20  页内标题带（y 36..92）亮像素：暗最小 1083 / 浅最小 24900。）
$HEADER_MIN = 100
$HEADING_MIN = 20
$BODY_MIN = 300
$DIFF_MIN = 2000
$SHOT_MIN_BYTES = 5000

# 页签栏几何（顶部通栏，2026-12-12 标定）：参数与 scripts\theme_shots.ps1:646-674 同源。
$TAB_BAND_Y0 = 33            # 扫描带上界（客户区 y；theme_shots 同一值）
$TAB_BAND_Y1 = 60            # 扫描带下界（页签行本体 29..64，取中段避开上下边框）
$TAB_CLUSTER_GAP_MIN = 8     # 相邻页签簇之间至少留的空白列（四簇互不重叠判据）
$TAB_CONTENT_PAD = 8         # 面板内容盒左右内边距：内容盒 x=8..(宽-9)（app.rs:289-290）
$TAB_RIGHT_GAP_MAX = 12      # 末页签底色块右缘到窗口右缘的最大空白（改后 8；改前 158）
$TAB_PILL_W_TOL = 6          # 四格等宽容差（改后四格均 104；改前 60/86/60/60）

if (-not (Test-Path $Binary)) {
    Write-Host "TABS=ENV_MISSING 二进制不存在：$Binary"
    exit 2
}
$binItem = Get-Item $Binary
$binSha = (Get-FileHash -Algorithm SHA256 $Binary).Hash.ToLower()
$buildInfo = ('mtime=' + $binItem.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss') + ' bytes=' + $binItem.Length + ' sha256=' + $binSha.Substring(0, 16))

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$work = Join-Path $OutRoot ('tabs-' + $stamp)
$cfg = Join-Path $work 'cfg'
$data = Join-Path $work 'data'
$diag = Join-Path $work 'diag'
New-Item -ItemType Directory -Path $cfg -Force | Out-Null
New-Item -ItemType Directory -Path $data -Force | Out-Null
New-Item -ItemType Directory -Path $diag -Force | Out-Null
$outLog = Join-Path $work 'gui.out.log'
$errLog = Join-Path $work 'gui.err.log'
$transcript = Join-Path $work 'transcript.txt'
try { Start-Transcript -Path $transcript -Force | Out-Null } catch { }
# 防御: transcript 只是辅助留痕，失败不该中断验证｜依据: 主流程另有 Write-Host 与 tabs-result.json 落盘｜移除: 不再需要 transcript 时删掉

Write-Host ('TABS_BUILD binary=' + $Binary + ' ' + $buildInfo)
Write-Host ('TABS_WORKDIR ' + $work)

$script:proc = $null
$problems = New-Object System.Collections.Generic.List[string]
$tabResults = New-Object System.Collections.Generic.List[object]
$exitCode = 0
$winTitle = ''
$clientSize = ''
$cursorBackup = $null

function Get-Sha256Hex([string]$Text) {
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
    ($hash | ForEach-Object { $_.ToString('x2') }) -join ''
}

# ---------- 配置：优先复用"本地有缓存"的样本配置（避免联网下载拖慢/失败） ----------
if (Test-Path $SampleCfg) {
    $cfgObj = Get-Content -Raw -Encoding UTF8 $SampleCfg | ConvertFrom-Json
    $kept = @()
    foreach ($list in $cfgObj.filter.filterLists) {
        $key = Get-Sha256Hex $list.url
        if (Test-Path (Join-Path (Join-Path $SourceData 'filters') ($key + '.cache.txt'))) { $kept += $list }
    }
    $cfgObj.filter.filterLists = $kept
    $cfgObj.filter.rules = @('||ads.example.com^', '! 自定义测试规则', '##.ad-banner')
    $cfgObj.certmanager.caInstalled = $false
    [System.IO.File]::WriteAllText((Join-Path $cfg 'config.json'), ($cfgObj | ConvertTo-Json -Depth 12), (New-Object System.Text.UTF8Encoding($false)))
    $cacheDir = Join-Path $SourceData 'filters'
    if (Test-Path $cacheDir) { Copy-Item -Path $cacheDir -Destination (Join-Path $data 'filters') -Recurse -Force }
    Write-Host ('CONFIG sample=yes lists_with_cache=' + @($kept).Count)
} else {
    Write-Host 'CONFIG sample=no（用空配置目录，由应用生成默认配置；列表下载可能拖慢启动）'
}

# ---------- Win32：窗口枚举/截图/输入 ----------
$winSig = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public class Win {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder t, int m);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr hWnd, StringBuilder t, int m);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT r);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hWnd, out RECT r);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr hWnd, ref POINT p);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT p);
    [DllImport("user32.dll")] public static extern uint SendInput(uint n, INPUT[] i, int cb);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] public struct MOUSEINPUT { public int dx, dy; public uint mouseData, dwFlags, time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)] public struct INPUT { public uint type; public MOUSEINPUT mi; }
    public static List<IntPtr> WindowsOf(uint targetPid) {
        List<IntPtr> result = new List<IntPtr>();
        EnumWindows(delegate(IntPtr hWnd, IntPtr lParam) { uint pid; GetWindowThreadProcessId(hWnd, out pid); if (pid == targetPid) { result.Add(hWnd); } return true; }, IntPtr.Zero);
        return result;
    }
    public static string TitleOf(IntPtr h) { StringBuilder sb = new StringBuilder(512); GetWindowTextW(h, sb, 512); return sb.ToString(); }
    public static string ClassOf(IntPtr h) { StringBuilder sb = new StringBuilder(256); GetClassNameW(h, sb, 256); return sb.ToString(); }
    // 兜底点击：直接投递鼠标消息（客户区坐标）。实测在"真实光标不在窗口内"时会被 egui 丢弃，
    // 只在真实点击连续失败后试一次。
    public static bool ClickClient(IntPtr h, int cx, int cy) {
        IntPtr lp = (IntPtr)((cy << 16) | (cx & 0xFFFF));
        PostMessage(h, 0x0200, IntPtr.Zero, lp);
        System.Threading.Thread.Sleep(30);
        PostMessage(h, 0x0201, (IntPtr)1, lp);
        System.Threading.Thread.Sleep(50);
        PostMessage(h, 0x0202, IntPtr.Zero, lp);
        return true;
    }
    // 主路径：真实光标移到屏幕点（触发窗内 CursorMoved）＋ SendInput 左键按下/抬起（屏幕坐标）。
    public static bool RealClick(int sx, int sy) {
        SetCursorPos(sx, sy);
        System.Threading.Thread.Sleep(80);
        INPUT[] inp = new INPUT[2];
        inp[0].type = 0; inp[0].mi.dwFlags = 0x0002;
        inp[1].type = 0; inp[1].mi.dwFlags = 0x0004;
        bool ok1 = SendInput(1, new INPUT[] { inp[0] }, Marshal.SizeOf(typeof(INPUT))) == 1;
        System.Threading.Thread.Sleep(70);
        bool ok2 = SendInput(1, new INPUT[] { inp[1] }, Marshal.SizeOf(typeof(INPUT))) == 1;
        return ok1 && ok2;
    }
    public static int[] Cursor() { POINT p; GetCursorPos(out p); return new int[] { p.X, p.Y }; }
}
'@
Add-Type -TypeDefinition $winSig

# ---------- 像素判定：页签识别 / 亮度统计 / 帧间差异 ----------
$pixSig = @'
using System;
public class TabInfo {
    public int[] Starts;      // 每个页签墨迹簇（图标+文字）的 x 区间（客户区坐标）
    public int[] Ends;
    public int[] Centers;     // 每簇中心 x（= theme_shots 的点击 x）
    public int Selected;      // 选中页签下标（底色块覆盖哪个墨迹簇），-1=没找到
    public int ClickY;        // 点击 y（页签行中线 = theme_shots 的 tabY）
    public int PillLeft;      // 选中页签底色块像素范围（-1=未识别）
    public int PillRight;
    public int PillWidth;
    public int PillTop;       // 底色块行范围（诊断用；点击不用它）
    public int PillBottom;
    public int BarTop;        // 页签行扫描带
    public int BarBot;
    public string Debug;
}
public class BandStat { public int Bright; public int Colored; }
public static class Pix {
    static double Srgb(int c) {
        double v = c / 255.0;
        return v <= 0.04045 ? v / 12.92 : System.Math.Pow((v + 0.055) / 1.055, 2.4);
    }
    // ---------- 顶部页签栏定位（2026-12-12 重写；参数与 scripts\theme_shots.ps1:646-674 同源） ----------
    // 2026-12-11 页签栏已移到顶部（原版布局）；2026-12-12 起四格等宽铺满内容盒。
    // 标定来源＝theme_shots（由 ui-fix 线实测：n=4 中心x=60,170,278,390）：
    //   扫描带 y=33..60（450x670 客户区；页签行本体 29..64），
    //   墨迹阈值 0.30（选中底色块与栏底亮度差只有 0.046/0.236，故意不算墨迹，否则四槽连成一簇），
    //   水平间隙 >14px 分簇、簇宽 <6px 丢弃。
    // 与 theme_shots 的唯一区别：**全宽扫描**。旧代码 `barRight = 宽×0.60`（≈270px）只扫左侧 60%
    // （当年下半条右侧是「启动」按钮）；改后「设置」在 x=369..410 会被截掉 → 报"页签数不匹配"。
    public const int BAR_Y0 = 33;
    public const int BAR_Y1 = 60;
    public static TabInfo Tabs(byte[] buf, int stride, int w, int h) {
        TabInfo info = new TabInfo();
        int scanTop = BAR_Y0, scanBot = BAR_Y1;
        if (scanTop < 0) scanTop = 0;
        if (scanBot > h) scanBot = h;
        if (scanBot - scanTop < 8) { scanTop = Math.Max(0, h / 2 - 14); scanBot = Math.Min(h, scanTop + 28); }
        info.BarTop = scanTop; info.BarBot = scanBot;
        int nbRows = scanBot - scanTop;
        info.ClickY = (scanTop + scanBot) / 2;   // = theme_shots 的 tabY（450x670 时 46）
        info.PillLeft = -1; info.PillRight = -1; info.PillWidth = 0;
        info.PillTop = scanBot; info.PillBottom = scanTop - 1;
        if (nbRows <= 0 || w <= 0) {
            info.Starts = new int[0]; info.Ends = new int[0]; info.Centers = new int[0];
            info.Selected = -1; info.Debug = "empty band"; return info;
        }
        // 底色 = 页签栏内亮度众数（深色 #2f343c / 浅色 #f5f8fa 都稳定命中）。
        int[] hist = new int[201];
        for (int y = scanTop; y < scanBot; y++)
            for (int x = 0; x < w; x++) {
                int i = y * stride + x * 4;
                double L = 0.2126 * Srgb(buf[i + 2]) + 0.7152 * Srgb(buf[i + 1]) + 0.0722 * Srgb(buf[i]);
                hist[(int)Math.Round(L * 200)]++;
            }
        int mode = 0, bestH = -1;
        for (int k = 0; k < 201; k++) if (hist[k] > bestH) { bestH = hist[k]; mode = k; }
        double bgL = mode / 200.0;
        int[] ink = new int[w], fill = new int[w];
        for (int x = 0; x < w; x++)
            for (int y = scanTop; y < scanBot; y++) {
                int i = y * stride + x * 4;
                double L = 0.2126 * Srgb(buf[i + 2]) + 0.7152 * Srgb(buf[i + 1]) + 0.0722 * Srgb(buf[i]);
                double d = Math.Abs(L - bgL);
                if (d > 0.30) ink[x]++;          // 文字/图标（theme_shots 同一阈值）
                else if (d > 0.012) fill[x]++;   // 选中页签底色块（低对比填充）
            }
        // ① 墨迹簇：全宽扫描 → 间隙 >14px 切簇（= theme_shots Find-InkClusters 同参）
        int[] st = new int[w], en = new int[w];
        int n = 0, x0 = -1, lastInk = -1;
        for (int x = 0; x < w; x++) {
            if (ink[x] >= 2) { if (x0 < 0) x0 = x; lastInk = x; }
            else if (x0 >= 0 && (x - lastInk) > 14) {
                if (lastInk - x0 + 1 >= 6) { st[n] = x0; en[n] = lastInk; n++; }
                x0 = -1;
            }
        }
        if (x0 >= 0 && lastInk - x0 + 1 >= 6) { st[n] = x0; en[n] = lastInk; n++; }
        int[] starts = new int[n], ends = new int[n], centers = new int[n];
        for (int k = 0; k < n; k++) { starts[k] = st[k]; ends[k] = en[k]; centers[k] = (st[k] + en[k]) / 2; }
        info.Starts = starts; info.Ends = ends; info.Centers = centers;
        if (n == 0) { info.Selected = -1; info.Debug = "no tab blocks"; return info; }
        // ② 选中页签底色块：填充列占扫描带 ≥50% 行 → run；合并 ≤12 列间隙（文字会把块切断）→ 取宽 ≥40 的最宽 run
        int needRows = Math.Max(1, nbRows / 2);
        int[] fs = new int[w], fe = new int[w];
        int m = 0, rs = -1;
        for (int x = 0; x < w; x++) {
            if (fill[x] >= needRows) { if (rs < 0) rs = x; }
            else if (rs >= 0) { fs[m] = rs; fe[m] = x - 1; m++; rs = -1; }
        }
        if (rs >= 0) { fs[m] = rs; fe[m] = w - 1; m++; }
        int pillL = -1, pillR = -1, pillW = 0;
        for (int k = 0; k < m; k++) {
            int a = fs[k], b = fe[k];
            while (k + 1 < m && fs[k + 1] - b - 1 <= 12) { k++; b = fe[k]; }
            if (b - a + 1 >= 40 && b - a + 1 > pillW) { pillL = a; pillR = b; pillW = b - a + 1; }
        }
        if (pillL >= 0) { info.PillLeft = pillL; info.PillRight = pillR; info.PillWidth = pillW; }
        // ③ 选中页签 = 落在底色块内、且离块中心最近的墨迹簇（不依赖具体色相）
        int sel = -1;
        if (pillL >= 0) {
            double pc = (pillL + pillR) / 2.0, bestD = double.MaxValue;
            for (int k = 0; k < n; k++) {
                if (centers[k] < pillL || centers[k] > pillR) continue;
                double dd = Math.Abs(centers[k] - pc);
                if (dd < bestD) { bestD = dd; sel = k; }
            }
        }
        info.Selected = sel;
        // ④ 底色块行范围（诊断用；点击仍用扫描带中线）
        if (pillL >= 0) {
            int top = scanBot, bot = scanTop - 1;
            for (int y = Math.Max(0, scanTop - 10); y < Math.Min(h, scanBot + 10); y++) {
                int c = 0;
                for (int x = pillL; x <= pillR; x++) {
                    int i = y * stride + x * 4;
                    double L = 0.2126 * Srgb(buf[i + 2]) + 0.7152 * Srgb(buf[i + 1]) + 0.0722 * Srgb(buf[i]);
                    double d = Math.Abs(L - bgL);
                    if (d > 0.012 && d <= 0.30) c++;
                }
                if (c >= pillW * 0.6) { if (y < top) top = y; if (y > bot) bot = y; }
            }
            info.PillTop = top; info.PillBottom = bot;
        }
        info.Debug = "runs=" + n + " bgL=" + bgL.ToString("0.000")
            + " pill=" + (pillL >= 0 ? (pillL + ".." + pillR + "w" + pillW) : "none")
            + " pillRows=" + ((info.PillBottom >= info.PillTop) ? (info.PillBottom - info.PillTop + 1) : 0);
        return info;
    }
    public static BandStat Stat(byte[] buf, int stride, int w, int y0, int y1) {
        if (y0 < 0) y0 = 0;
        BandStat s = new BandStat();
        for (int y = y0; y < y1; y++) {
            for (int x = 0; x < w; x++) {
                int i = y * stride + x * 4;
                int r = buf[i + 2], g = buf[i + 1], b = buf[i];
                if (Math.Max(r, Math.Max(g, b)) > 110) s.Bright++;
                if (Math.Abs(r - g) + Math.Abs(g - b) > 30) s.Colored++;
            }
        }
        return s;
    }
    public static int Diff(byte[] a, byte[] b, int stride, int w, int y0, int y1) {
        if (y0 < 0) y0 = 0;
        int cnt = 0;
        for (int y = y0; y < y1; y++) {
            for (int x = 0; x < w; x++) {
                int i = y * stride + x * 4;
                int d = Math.Abs(a[i] - b[i]) + Math.Abs(a[i + 1] - b[i + 1]) + Math.Abs(a[i + 2] - b[i + 2]);
                if (d > 40) cnt++;
            }
        }
        return cnt;
    }
}
'@
Add-Type -TypeDefinition $pixSig
Add-Type -AssemblyName System.Drawing

# 客户区截图（CopyFromScreen；窗口已置顶，不会被别的窗口遮住）。
# 返回字节缓冲，供像素判定复用，避免为判定再读一次 PNG。
function Get-ClientShot([IntPtr]$hwnd, [string]$path) {
    $r = New-Object Win+RECT
    if (-not [Win]::GetClientRect($hwnd, [ref]$r)) { throw 'GetClientRect 失败' }
    $w = $r.Right - $r.Left
    $h = $r.Bottom - $r.Top
    $p = New-Object Win+POINT
    $p.X = 0; $p.Y = 0
    if (-not [Win]::ClientToScreen($hwnd, [ref]$p)) { throw 'ClientToScreen 失败' }
    $bmp = New-Object System.Drawing.Bitmap -ArgumentList $w, $h
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try { $g.CopyFromScreen($p.X, $p.Y, 0, 0, (New-Object System.Drawing.Size -ArgumentList $w, $h)) } finally { $g.Dispose() }
    $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
    $d = $bmp.LockBits((New-Object System.Drawing.Rectangle -ArgumentList 0, 0, $w, $h), [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $bytes = New-Object byte[] ($d.Stride * $h)
    [System.Runtime.InteropServices.Marshal]::Copy($d.Scan0, $bytes, 0, $bytes.Length)
    $stride = $d.Stride
    $bmp.UnlockBits($d)
    $bmp.Dispose()
    return @{ B = $bytes; S = $stride; W = $w; H = $h; OX = $p.X; OY = $p.Y; Path = $path }
}

function Find-MainWindow([int]$TargetPid) {
    $best = [IntPtr]::Zero
    $bestArea = 0
    foreach ($hw in [Win]::WindowsOf([uint32]$TargetPid)) {
        if (-not [Win]::IsWindowVisible($hw)) { continue }
        $title = [Win]::TitleOf($hw)
        $class = [Win]::ClassOf($hw)
        if (-not ($title -like 'Zen*')) { continue }
        if ($class -eq 'ConsoleWindowClass' -or $class -eq 'PseudoConsoleWindow') { continue }
        $rect = New-Object Win+RECT
        if (-not [Win]::GetWindowRect($hw, [ref]$rect)) { continue }
        $ww = $rect.Right - $rect.Left
        $hh = $rect.Bottom - $rect.Top
        if ($ww -le 300 -or $hh -le 300) { continue }
        if ($ww * $hh -gt $bestArea) { $bestArea = $ww * $hh; $best = $hw }
    }
    return $best
}

function Get-ProblemsText([string]$path) {
    # 防御: 日志文件首次运行时还没生成，读不到按空串处理，不能因此判 panic｜依据: 启动后日志由应用自行创建｜移除: 无
    if (-not (Test-Path $path)) { return '' }
    return (Get-Content -Raw -Encoding UTF8 $path -ErrorAction SilentlyContinue)
}

function Test-Panic([string]$text) {
    if (-not $text) { return $false }
    return ($text -match 'panicked at|thread .+ panicked|RUST_BACKTRACE|panic:')
}

try {
    # ---------- 1. 起进程 ----------
    $env:ZEN_PLUS_CONFIG_DIR = $cfg
    $env:ZEN_PLUS_DATA_DIR = $data
    $proc = Start-Process -FilePath $Binary -ArgumentList @('--start') -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog
    $script:proc = $proc
    Write-Host ('LAUNCH pid=' + $proc.Id)

    $mainLog = Join-Path (Join-Path $data 'logs') 'zen-plus-rs.log'
    $loaded = $false
    $deadline = (Get-Date).AddSeconds(120)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 400
        if (-not (Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)) { break }
        if (Test-Path $mainLog) {
            if ((Get-Content -Raw -Encoding UTF8 $mainLog -ErrorAction SilentlyContinue) -match 'filter finalize') { $loaded = $true; break }
        }
    }
    Write-Host ('RULELOAD finalize_seen=' + $loaded)

    # ---------- 2. 找主窗口 ----------
    $handle = [IntPtr]::Zero
    $deadline = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)) { break }
        $h2 = Find-MainWindow $proc.Id
        if ($h2 -ne [IntPtr]::Zero) { $handle = $h2; break }
        Start-Sleep -Milliseconds 400
    }
    if ($handle -eq [IntPtr]::Zero) {
        $problems.Add('WINDOW 90s 内未找到标题以 Zen 开头的可见主窗口（>300x300）')
        $exitCode = 2
        throw 'window-not-found'
    }
    $winTitle = [Win]::TitleOf($handle)
    Write-Host ('MAIN handle=' + $handle + ' title=' + $winTitle)
    if (-not ($winTitle -like 'Zen*')) {
        $problems.Add('TITLE 窗口标题不是 Zen 开头：' + $winTitle)
    }

    # 隐藏控制台子窗口，并把自己置顶（截图不会被遮挡；点击用 PostMessage 不依赖前台）
    foreach ($hw in [Win]::WindowsOf([uint32]$proc.Id)) {
        if ([Win]::ClassOf($hw) -eq 'ConsoleWindowClass') { [void][Win]::ShowWindow($hw, 0); Write-Host ('CONSOLE hidden handle=' + $hw) }
    }
    [void][Win]::ShowWindow($handle, 9)
    $TOPMOST = [IntPtr](-1)
    $NOTOPMOST = [IntPtr](-2)
    $SWP_NOSIZE = 0x0001
    $SWP_NOMOVE = 0x0002
    $SWP_NOACTIVATE = 0x0010
    [void][Win]::SetWindowPos($handle, $TOPMOST, 0, 0, 0, 0, ($SWP_NOSIZE -bor $SWP_NOMOVE -bor $SWP_NOACTIVATE))
    [void][Win]::SetForegroundWindow($handle)
    Start-Sleep -Milliseconds 1000

    # ---------- 3. 初帧 + 页签几何（顶部通栏，四条硬断言） ----------
    # 截图前先把真实光标移出窗口：hover 会改页签底色，不清掉会把底色块判错（与每页截图同一处理）。
    [void][Win]::SetCursorPos(1850, 1050)
    Start-Sleep -Milliseconds 300
    $shot = Get-ClientShot $handle (Join-Path $work '00-before.png')
    $clientSize = ('{0}x{1}' -f $shot.W, $shot.H)
    Write-Host ('CLIENT w=' + $shot.W + ' h=' + $shot.H + ' origin=' + $shot.OX + ',' + $shot.OY)
    $clientW = $shot.W
    $contentRight = $shot.W - 1 - $TAB_CONTENT_PAD
    $ti = [Pix]::Tabs($shot.B, $shot.S, $shot.W, $shot.H)
    $centers = ($ti.Centers -join ',')
    Write-Host ('TABBAR n=' + $ti.Starts.Length + ' centers=' + $centers + ' selected=' + $ti.Selected + ' clickY=' + $ti.ClickY + ' band=' + $ti.BarTop + '..' + $ti.BarBot + ' contentRight=' + $contentRight + ' ' + $ti.Debug)
    for ($k = 0; $k -lt $ti.Starts.Length; $k++) {
        Write-Host ('  run[' + $k + '] x=' + $ti.Starts[$k] + '..' + $ti.Ends[$k] + ' center=' + $ti.Centers[$k] + ' width=' + ($ti.Ends[$k] - $ti.Starts[$k] + 1))
    }
    # 判定① 页签簇数 = 源码 Tab::ALL 的 4 个
    if ($ti.Starts.Length -ne $Tabs.Count) {
        $problems.Add(('TABBAR 识别到 ' + $ti.Starts.Length + ' 个页签簇，源码 Tab::ALL 是 ' + $Tabs.Count + ' 个（app.rs:42-58）'))
        $exitCode = 2
        throw 'tabbar-mismatch'
    }
    # 判定② 四簇互不重叠：相邻簇之间至少留 $TAB_CLUSTER_GAP_MIN 列空白
    for ($k = 1; $k -lt $ti.Starts.Length; $k++) {
        $gapPx = $ti.Starts[$k] - $ti.Ends[$k - 1] - 1
        Write-Host ('  cluster_gap[' + ($k - 1) + '->' + $k + ']=' + $gapPx + 'px')
        if ($gapPx -lt $TAB_CLUSTER_GAP_MIN) {
            $problems.Add(('TABBAR 簇[' + ($k - 1) + ']与簇[' + $k + ']粘连：空白 ' + $gapPx + 'px < ' + $TAB_CLUSTER_GAP_MIN + 'px（四格应互不重叠）'))
        }
    }
    # 判定③a 最右簇右缘 ≤ 内容区右缘（面板内容盒 x=8..(宽−9)，见 app.rs:289-290）
    $rightmostEnd = $ti.Ends[$ti.Ends.Length - 1]
    Write-Host ('TABBAR_RIGHT rightmost_end=' + $rightmostEnd + ' content_right=' + $contentRight + ' slack=' + ($contentRight - $rightmostEnd))
    if ($rightmostEnd -gt $contentRight) {
        $problems.Add(('TABBAR 最右簇右缘 ' + $rightmostEnd + ' > 内容区右缘 ' + $contentRight + '（页签内容溢出内容盒）'))
    }

    # ---------- 4. 逐页签点击 → 截图 → 判定 ----------
    # 点击顺序 1,2,3,0：启动默认选中 0（主页），先跳走再点回来，"每个页签都真正切换过一次"。
    $order = @(1, 2, 3, 0)
    $prevShot = $null
    $prevName = ''
    $pillWidths = @()
    $tiSettings = $null
    $rightGap = -1
    $cursorBackup = [Win]::Cursor()
    foreach ($n in $order) {
        $tab = $Tabs[$n]
        $name = ('{0}-{1}' -f $tab.N, $tab.En.ToLower())
        $shotPath = Join-Path $work ('tab-' + $name + '.png')
        $runsSeen = 0
        $method = ''
        $selected = -1
        $clicked = $false
        # 每轮先用当前帧重算页签几何（选中底色块 / hover 会改变文本块边界；ClickY 恒取扫描带中线）
        $geomNow = [Pix]::Tabs($shot.B, $shot.S, $shot.W, $shot.H)
        # 防御: 极端情况下识别不到 4 个页签簇时，沿用上一轮几何而不是清零（否则点击坐标全丢）｜依据: 页签栏布局在运行期间不变（app.rs:286-303）｜移除: 若页签数量可变则改为直接失败
        if ($geomNow.Starts.Length -eq $Tabs.Count) { $ti = $geomNow }

        for ($attempt = 1; $attempt -le 3; $attempt++) {
            if ($attempt -gt 1) {
                Start-Sleep -Milliseconds 300
                # 真实点击依赖窗口在最上层：重试前重新置顶激活
                [void][Win]::SetWindowPos($handle, [IntPtr](-1), 0, 0, 0, 0, (0x0001 -bor 0x0002))
                [void][Win]::SetForegroundWindow($handle)
            }
            $cx = [int](($ti.Starts[$n] + $ti.Ends[$n]) / 2)
            $cy = $ti.ClickY
            if ($attempt -le 2) {
                $okClick = [Win]::RealClick(($shot.OX + $cx), ($shot.OY + $cy))
                $method = if ($okClick) { 'SendInput' } else { 'SendInput-failed' }
            } else {
                [void][Win]::ClickClient($handle, $cx, $cy)
                $method = 'PostMessage'
            }
            Start-Sleep -Milliseconds 700
            $check = Get-ClientShot $handle (Join-Path $diag ('check-' + $name + '-a' + $attempt + '.png'))
            $tiCheck = [Pix]::Tabs($check.B, $check.S, $check.W, $check.H)
            $selected = $tiCheck.Selected
            $runsSeen = $tiCheck.Starts.Length
            $shot = $check
            if ($selected -eq $n -and $runsSeen -eq $Tabs.Count) { $clicked = $true; break }
        }
        # 把真实光标移出窗口：让 hover 高亮消失，截图状态对每个页签一致
        [void][Win]::SetCursorPos(1850, 1050)
        Start-Sleep -Milliseconds 350
        $shot = Get-ClientShot $handle $shotPath
        $tiFinal = [Pix]::Tabs($shot.B, $shot.S, $shot.W, $shot.H)
        $selected = $tiFinal.Selected
        if (-not $clicked) {
            $problems.Add(('CLICK 页签[' + $n + ' ' + $tab.En + '] 真实点击 2 次 + 兜底 PostMessage 1 次后仍未切换（最后 selected=' + $selected + '）'))
        }

        $alive = [bool](Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)
        $statHeader = [Pix]::Stat($shot.B, $shot.S, $shot.W, 2, 31)
        $statHeading = [Pix]::Stat($shot.B, $shot.S, $shot.W, 36, 92)
        $statBody = [Pix]::Stat($shot.B, $shot.S, $shot.W, 36, [Math]::Max(37, $shot.H - 30))
        $tiFinal = [Pix]::Tabs($shot.B, $shot.S, $shot.W, $shot.H)
        # 记录本页签被选中时的底色块宽度/右缘（四格等宽 + 铺满 判定用）
        $pillWidths += $tiFinal.PillWidth
        if ($n -eq ($Tabs.Count - 1)) { $tiSettings = $tiFinal }
        $diffPrev = -1
        if ($prevShot) {
            $diffPrev = [Pix]::Diff($prevShot.B, $shot.B, $shot.S, $shot.W, 36, [Math]::Max(37, $shot.H - 30))
        }
        $bytes = 0
        if (Test-Path $shotPath) { $bytes = (Get-Item $shotPath).Length }
        $errText = Get-ProblemsText $errLog
        $outText = Get-ProblemsText $outLog
        $appLogText = Get-ProblemsText (Join-Path (Join-Path $data 'logs') 'zen-plus-rs.log')
        $panic = (Test-Panic $errText) -or (Test-Panic $outText) -or (Test-Panic $appLogText)

        $checks = New-Object System.Collections.Generic.List[string]
        $fail = New-Object System.Collections.Generic.List[string]
        if ($selected -eq $n) { $checks.Add('SWITCH') } else { $fail.Add(('SWITCH 期望选中 [' + $n + '] 实际 [' + $selected + ']')) }
        if ($tiFinal.Starts.Length -eq $Tabs.Count) { $checks.Add('TABBAR') } else { $fail.Add(('TABBAR 页签数 ' + $tiFinal.Starts.Length + ' != ' + $Tabs.Count)) }
        if ($statHeader.Bright -ge $HEADER_MIN) { $checks.Add('TITLE') } else { $fail.Add(('TITLE 标题条亮像素 ' + $statHeader.Bright + ' < ' + $HEADER_MIN)) }
        if ($statHeading.Bright -ge $HEADING_MIN) { $checks.Add('PAGE_TITLE') } else { $fail.Add(('PAGE_TITLE 页内标题带亮像素 ' + $statHeading.Bright + ' < ' + $HEADING_MIN + '（页标题疑似不可见）')) }
        if ($statBody.Bright -ge $BODY_MIN) { $checks.Add('CONTENT') } else { $fail.Add(('CONTENT 内容区亮像素 ' + $statBody.Bright + ' < ' + $BODY_MIN + '（疑似空白页）')) }
        if ($bytes -ge $SHOT_MIN_BYTES) { $checks.Add('SHOT') } else { $fail.Add(('SHOT 截图仅 ' + $bytes + ' 字节')) }
        if ($alive) { $checks.Add('ALIVE') } else { $fail.Add('ALIVE 切换后进程已退出') }
        if (-not $panic) { $checks.Add('NOPANIC') } else { $fail.Add('PANIC 日志出现 panic 文本') }
        if (-not $prevShot) {
            $checks.Add('DIFF_FIRST')
        } elseif ($diffPrev -ge $DIFF_MIN) {
            $checks.Add('DIFF')
        } else {
            $fail.Add(('DIFF 与上一页（' + $prevName + '）内容差异 ' + $diffPrev + ' < ' + $DIFF_MIN + '（页面内容疑似未变）'))
        }

        $verdict = if ($fail.Count -eq 0) { 'PASS' } else { 'FAIL' }
        Write-Host ('TAB ' + $n + ' name=' + $tab.Zh + '/' + $tab.En + ' verdict=' + $verdict + ' method=' + $method + ' selected=' + $selected + ' runs=' + $tiFinal.Starts.Length + ' header_px=' + $statHeader.Bright + ' heading_px=' + $statHeading.Bright + ' body_px=' + $statBody.Bright + ' diff_prev=' + $diffPrev + ' alive=' + $alive + ' shot=' + $shotPath + ' size=' + $shot.W + 'x' + $shot.H + ' bytes=' + $bytes + ' checks=' + ($checks -join ',') + ' err=' + ($fail -join ' | '))
        foreach ($f in $fail) { $problems.Add(('TAB[' + $n + ' ' + $tab.En + '] ' + $f)) }

        $tabResults.Add([ordered]@{
                n = $n; zh = $tab.Zh; en = $tab.En; verdict = $verdict; method = $method
                selected = $selected; runs = $tiFinal.Starts.Length
                header_px = $statHeader.Bright; heading_px = $statHeading.Bright; body_px = $statBody.Bright; diff_prev = $diffPrev
                alive = $alive; shot = $shotPath; width = $shot.W; height = $shot.H; bytes = $bytes
                checks = @($checks); errors = @($fail)
            })
        $prevShot = $shot
        $prevName = $tab.En
    }

    # ---------- 4b. 页签栏几何判定（顶部通栏）：铺满内容盒 + 四格等宽 ----------
    # 判定③b：末页签（设置）选中帧的底色块右缘到窗口右缘的空白 ≤ $TAB_RIGHT_GAP_MAX。
    #   实测：改后 8px（块 x=338..441，内容盒右缘 441）；改前 158px（块 x=232..291，页签栏只占左侧一小段）。
    #   这一条是"页签栏是否铺满"的判别式，旧的"找得到 4 个簇就算过"抓不到。
    if ($tiSettings -and $tiSettings.PillRight -ge 0) {
        $rightGap = $clientW - ($tiSettings.PillRight + 1)
        Write-Host ('TABGEOM settings_pill=' + $tiSettings.PillLeft + '..' + $tiSettings.PillRight + 'w' + $tiSettings.PillWidth + ' right_gap=' + $rightGap + 'px max=' + $TAB_RIGHT_GAP_MAX + ' content_right=' + $contentRight)
        if ($rightGap -gt $TAB_RIGHT_GAP_MAX) {
            $problems.Add(('TABGEOM 末页签底色块右缘到窗口右缘空白 ' + $rightGap + 'px > ' + $TAB_RIGHT_GAP_MAX + 'px：页签栏没铺满内容区（改后应为 8px，改前是 158px）'))
        }
        if ($tiSettings.PillRight -gt $contentRight) {
            $problems.Add(('TABGEOM 末页签底色块右缘 ' + $tiSettings.PillRight + ' > 内容区右缘 ' + $contentRight + '（溢出内容盒）'))
        }
    } else {
        $problems.Add('TABGEOM 「设置」选中帧里没识别到页签底色块，无法判定页签栏右缘')
    }
    # 判定④：四格等宽（每格被选中时的底色块宽度极差 ≤ $TAB_PILL_W_TOL）。
    #   实测：改后 104,104,104,104；改前 60,86,60,60（各格按文字估宽，明显不等）。
    $wset = @($pillWidths | Where-Object { $_ -gt 0 })
    if ($wset.Count -eq $Tabs.Count) {
        $wmin = ($wset | Measure-Object -Minimum).Minimum
        $wmax = ($wset | Measure-Object -Maximum).Maximum
        Write-Host ('TABSLOT pill_widths=' + ($wset -join ',') + ' min=' + $wmin + ' max=' + $wmax + ' tol=' + $TAB_PILL_W_TOL)
        if (($wmax - $wmin) -gt $TAB_PILL_W_TOL) {
            $problems.Add(('TABSLOT 四格不等宽：' + ($wset -join ',') + '（max-min=' + ($wmax - $wmin) + ' > ' + $TAB_PILL_W_TOL + '）'))
        }
    } else {
        $problems.Add(('TABSLOT 有页签没识别到底色块（各格宽度 ' + ($pillWidths -join ',') + '）'))
    }
} catch {
    if ($_.Exception.Message -ne 'window-not-found' -and $_.Exception.Message -ne 'tabbar-mismatch') {
        $problems.Add('FATAL ' + $_.Exception.Message)
        $exitCode = 2
    }
} finally {
    # ---------- 5. 关闭：先 --quit 走应用自己的退出通道，15s 不退才强杀本脚本记录的 PID ----------
    if ($script:proc -and $script:proc.Id) {
        $ownPid = $script:proc.Id
        if (Get-Process -Id $ownPid -ErrorAction SilentlyContinue) {
            $quitProc = $null
            try {
                $quitProc = Start-Process -FilePath $Binary -ArgumentList @('--quit') -PassThru -Wait -RedirectStandardOutput (Join-Path $work 'quit.out.log') -RedirectStandardError (Join-Path $work 'quit.err.log')
            } catch {
                $problems.Add('CLOSE 调 --quit 失败：' + $_.Exception.Message)
            }
            if ($quitProc) { Write-Host ('CLOSE quit_exit=' + $quitProc.ExitCode) }
            $exited = $false
            $deadline = (Get-Date).AddSeconds(15)
            while ((Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 300
                if (-not (Get-Process -Id $ownPid -ErrorAction SilentlyContinue)) { $exited = $true; break }
            }
            if (-not $exited) {
                Stop-Process -Id $ownPid -Force -ErrorAction SilentlyContinue
                Write-Host ('CLOSE killed pid=' + $ownPid + '（--quit 后 15s 未退出）')
                $problems.Add('CLOSE --quit 后 15s 未退出，已按自己记录的 PID 强制结束 pid=' + $ownPid)
            } else {
                Write-Host ('CLOSE exited pid=' + $ownPid)
            }
        } else {
            Write-Host ('CLOSE already-exited pid=' + $ownPid)
        }
    }
    # 还原真实光标位置（脚本会为点击移动它）
    # 防御: 还原失败不影响验证结论｜依据: 光标位置只是操作副作用，不是被测状态｜移除: 无
    try { if ($cursorBackup) { [void][Win]::SetCursorPos($cursorBackup[0], $cursorBackup[1]) } } catch { }
    try { Stop-Transcript | Out-Null } catch { }
}

# ---------- 6. 汇总 ----------
$sortedResults = @($tabResults | Sort-Object { [int]$_['n'] })
$passed = @($sortedResults | Where-Object { $_.verdict -eq 'PASS' }).Count
$failed = @($sortedResults | Where-Object { $_.verdict -eq 'FAIL' }).Count
$result = [ordered]@{
    generated_at = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    binary = $Binary
    build = $buildInfo
    workdir = $work
    window_title = $winTitle
    client = $clientSize
    tabs_source = 'crates/zen-gui/src/app.rs:42-58 Tab 枚举 / :286-303 顶部页签栏（四格等宽通栏）'
    tab_geometry = [ordered]@{
        # 页签定位口径与 scripts\theme_shots.ps1:646-674 同源；band/click_y 为实测值（450x670 客户区）
        band_y = '33..60'
        click_y = $ti.ClickY
        centers = $centers
        content_right = $(if ($clientW) { $clientW - 1 - $TAB_CONTENT_PAD } else { $null })
        settings_pill = $(if ($tiSettings -and $tiSettings.PillRight -ge 0) { ('' + $tiSettings.PillLeft + '..' + $tiSettings.PillRight) } else { 'none' })
        right_gap_px = $rightGap
        pill_widths = @($pillWidths)
    }
    tabs = @($sortedResults)
    passed = $passed
    failed = $failed
    problems = @($problems)
    verdict = if ($problems.Count -eq 0 -and $passed -eq $Tabs.Count) { 'PASS' } else { 'FAIL' }
}
$jsonPath = Join-Path $work 'tabs-result.json'
[System.IO.File]::WriteAllText($jsonPath, ($result | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
Write-Host ('RESULT_JSON ' + $jsonPath)

if ($problems.Count -eq 0 -and $passed -eq $Tabs.Count) {
    Write-Host ('TABS=PASS n=' + $Tabs.Count + ' centers=' + $centers + ' right_gap=' + $rightGap + 'px pill_widths=' + ($pillWidths -join ',') + ' total=' + $Tabs.Count + ' passed=' + $passed + ' failed=' + $failed + ' workdir=' + $work)
    exit 0
}
foreach ($p in $problems) { Write-Host ('  [FAIL] ' + $p) }
Write-Host ('TABS=FAIL n=' + $Tabs.Count + ' centers=' + $centers + ' passed=' + $passed + ' failed=' + $failed + ' reason=' + (@($problems) -join ' | ') + ' workdir=' + $work)
if ($exitCode -ne 0) { exit $exitCode }
exit 1
