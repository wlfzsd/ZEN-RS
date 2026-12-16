# theme=sysproxy-regress status=active date=2026-12-13
<#
.SYNOPSIS
  「系统代理 + 证书」回归矩阵：CLI 起停 / 双实例交错退出 / 强杀自愈 / 证书 / 失败路径 / GUI 启动路径。

.DESCRIPTION
  背景（不要重复定位，直接验）：
    - 缺陷：GUI 点「启动」只起代理、不写系统 PAC（Go 原版 app.go:240-255 是必设）。
      已在 crates/zen-gui/src/app.rs:876-897 补：启动成功后 set_system_proxy(true)，
      失败回滚停止并报错；停止后 set_system_proxy(false)。
    - CLI `--start --hidden` 写 PAC（crates/zen-gui/src/main.rs:771）；2026-12-13 按 lead 裁决（R1）
      改为「与 GUI 同语义」：设 PAC 失败 → ERROR 日志 → 回滚 backend.stop() → 退出码 1，
      不留「代理在监听但系统代理没设」的中间态（main.rs:771-798）；退出还原见 :810。
- 本次回归对象是 `<仓库>\target\release\zen-plus-rs.exe` 的字节（sha256 前缀默认 2CA7F631BBB63B57，
      2026-12-13 13:39:57 重建，含 R1 修复），不是 git commit；sha 不匹配即判失败（验错字节等于没验）。

  安全纪律（硬约束，脚本自带）：
    1. 默认 dry：只打印步骤与判定，不写注册表、不启动进程；加 -Run 才执行。
    2. 每个步骤：步前快照 HKCU Internet Settings 五值（含类型）＋ HKCU\Software\ZenPlus\SysProxyBaseline，
       步骤无论成败都在 finally 里逐值还原并回读断言；回读不一致 = 该步失败。
    3. 全程结束再按脚本起跑快照还原一次并回读断言（双保险）。
    4. 每实例独立 --port 0 + ZEN_PLUS_DATA_DIR/ZEN_PLUS_CONFIG_DIR 沙箱目录；绝不使用用户主配置。
    5. 只按 PID 精确强杀自己启动的进程（taskkill /PID，先核对 Process.Path == Exe）；
       禁止 /IM、禁止按进程名杀。
    6. 禁止 --install-ca；禁止合成鼠标点击（GUI 路径用 `--start` 自动启动 + `--quit` 收尾）。
    7. 不 git commit、不跑全量 build.ps1 test --workspace。

  矩阵（每条都有命令与关键断言）：
    0    preflight：exe 存在 + sha256 前缀、无其它 zen-plus-rs 实例、起跑状态不是 Zen 形状 PAC
    1    CLI 起停：--start --hidden 写 PAC（五键）＋ PAC 内容 `return "PROXY 127.0.0.1:<port>"`；
         --quit 后五键逐值（含类型）回到起跑前；快照/全局基准不残留
    1B   GUI 启动路径：`--start`（不点鼠标）走 app.rs spawn_start → 写 PAC；--quit 后逐值还原
    2    两实例交错退出：A/B 各自 PAC；先退 A 再退 B、先退 B 再退 A 两轮；
         每步记录 PAC 值；最终 = 用户原值（≠A/B 任一 PAC）；CAS 日志行
    3    强杀自愈：taskkill /PID /F → 注册表残留 + 端口无监听 + 有快照/有基准；
         再启动检测并自愈（日志对应行）；最终还原
    4    证书：根库 Zen 证书恰 2 张（共享 %LocalAppData%\Zen\ca + Go 原版），
         scripts\cert_audit.ps1 末行 CERT_AUDIT=PASS；--ca-status 退出码 0
    4b   PAC 端口被占：CLI 必须退出码≠0、代理端口无监听、PAC 未被写入、无快照残留（R1 修复验收）
    4c   正常路径：CLI --start --hidden 写出 PAC 后 --quit，进程退出码仍为 0（成功路径不回归）
    5    失败路径：5a 代理端口被占 → 显式失败（exit 1）且不写 PAC；
         5b PAC 端口被占 → 与 4b 同语义（保留原编号做重复验证：exit 1 + 回滚 + 不写 PAC）；
         5c 上游配死端口 → 启动不因此失败（与 Go 一致）且 PAC 不指向死上游；
         5d GUI 启动时 PAC 端口被占 → 走 app.rs:876-897 回滚停止并报错
    护栏：每步与全程快照 HKCU\...\CurrentVersion\Run（整键 reg export + 逐值规范化），
         收尾回读断言逐值相等；若 Run 键被写/被改 → 打印 RUN_KEY_DIFF=… 并 FAIL（不自动删除，用户资产）

.PARAMETER Run
  真正执行矩阵（默认 dry 打印）。

.PARAMETER Exe
被测 exe，默认 `<仓库>\target\release\zen-plus-rs.exe`。

.PARAMETER ExpectShaPrefix
  exe sha256 期望前缀（默认 2CA7F631BBB63B57，2026-12-13 R1 重建件）；传空串跳过校验。

.PARAMETER OutRoot
  证据目录父目录；默认 <repo>\测试临时\sysproxy_regress_20261213。

.PARAMETER Only
  只跑指定步骤，逗号分隔（如 '1,3'）；默认全跑。

.PARAMETER SkipGui
  跳过 1B / 5d 两个会开窗口的 GUI 用例。

.OUTPUTS
  末行 SYSPROXY_REGRESS=PASS|FAIL（dry 模式为 SYSPROXY_REGRESS=DRY-RUN）；
  退出码 0=通过（dry 恒 0）、1=不通过。

.EXAMPLE
  pwsh -NoProfile -File scripts\sysproxy_regress.ps1
  pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\sysproxy_regress.ps1 -Run

.NOTES
  写盘落点：只在 <repo>\测试临时\sysproxy_regress_20261213\<时间戳>\ 下写证据（规则37：不进 TEMP）。
#>
param(
    [switch]$Run,
    [string]$Exe = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe'),
    [string]$ExpectShaPrefix = '2CA7F631BBB63B57',
    [string]$OutRoot = '',
    [string]$Only = '',
    [switch]$SkipGui,
    [int]$StartTimeoutSec = 60,
    [int]$ExitTimeoutSec = 40,
    [int]$GuiTimeoutSec = 90
)

$ErrorActionPreference = 'Stop'

$projRoot = Split-Path -Parent $PSScriptRoot
$subKey = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$valueNames = @('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL', 'AutoDetect')
$baseSubKey = 'Software\ZenPlus'
$baseValueName = 'SysProxyBaseline'
$zenPacPattern = '^http://(127\.0\.0\.1|localhost):\d+/proxy\.pac$'
$runSubKey = 'Software\Microsoft\Windows\CurrentVersion\Run'

$script:failures = New-Object System.Collections.Generic.List[string]
$script:warnings = New-Object System.Collections.Generic.List[string]
$script:instances = New-Object System.Collections.Generic.List[object]
$script:stepResults = New-Object System.Collections.Generic.List[object]
$script:onlySet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
if ($Only.Trim().Length -gt 0) {
    foreach ($id in ($Only -split ',')) {
        $t = $id.Trim()
        if ($t.Length -gt 0) { $null = $script:onlySet.Add($t) }
    }
}
$script:runDir = ''
$script:reportPath = ''
$script:stepDir = ''
$script:curBefore = $null
$script:abort = $false
$script:certBaseline = @()
$script:timeline = New-Object System.Collections.Generic.List[string]
$script:runKeyCanon = ''
$script:runKeyBeforeExport = ''

# ---------------------------------------------------------------- 基础输出
function Note([string]$Text) {
    $line = (Get-Date -Format 'HH:mm:ss.fff') + ' ' + $Text
    # Write-Host 而非 Write-Output：本脚本大量函数把对象作为返回值，
    # Write-Output 会把日志行混进函数返回值（管道污染），Write-Host 只进宿主输出。
    Write-Host $line
    if ($script:reportPath -and (Test-Path -LiteralPath (Split-Path -Parent $script:reportPath))) {
        Add-Content -LiteralPath $script:reportPath -Value $line -Encoding UTF8
    }
}

function Note-Timeline([string]$Text) {
    $script:timeline.Add($Text)
    Note ('[TIMELINE] ' + $Text)
}

function Add-Failure([string]$Text) {
    $script:failures.Add($Text)
    Note ('[FAIL] ' + $Text)
}

function Add-Warning([string]$Text) {
    $script:warnings.Add($Text)
    Note ('[WARN] ' + $Text)
}

function Assert-True([string]$Name, [bool]$Condition, [string]$Detail = '') {
    if ($Condition) {
        Note ('[ASSERT] PASS ' + $Name + $(if ($Detail) { ' | ' + $Detail } else { '' }))
        return
    }
    Add-Failure ('[ASSERT] FAIL ' + $Name + $(if ($Detail) { ' | ' + $Detail } else { '' }))
}

function Assert-Eq([string]$Name, $Expected, $Actual) {
    $e = [string]$Expected
    $a = [string]$Actual
    Assert-True $Name ($e -ceq $a) ('expected=[' + $e + '] actual=[' + $a + ']')
}

# ---------------------------------------------------------------- 注册表快照/还原（五值 + 全局基准）
function Read-ProxyState {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($subKey)
    $result = [ordered]@{}
    if ($null -eq $key) { return $result }
    try {
        $existing = @($key.GetValueNames())
        foreach ($n in $valueNames) {
            if ($existing -contains $n) {
                $result[$n] = [ordered]@{
                    kind = [int]$key.GetValueKind($n)
                    data = $key.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                }
            }
        }
    }
    finally { $key.Close() }
    return $result
}

function Get-StateCanon($state) {
    $parts = foreach ($n in $valueNames) {
        if ($state.Contains($n)) { $n + '(' + $state[$n].kind + ')=[' + [string]$state[$n].data + ']' }
        else { $n + '=<absent>' }
    }
    return ($parts -join '; ')
}

function Get-StateJson($state) { return ($state | ConvertTo-Json -Compress -Depth 5) }

function Restore-ProxyState($state) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($subKey, $true)
    if ($null -eq $key) { throw "无法以写权限打开 HKCU\\$subKey" }
    try {
        $existing = @($key.GetValueNames())
        foreach ($n in $valueNames) {
            if ($state.Contains($n)) {
                $kind = [Microsoft.Win32.RegistryValueKind]$state[$n].kind
                $key.SetValue($n, $state[$n].data, $kind)
            }
            elseif ($existing -contains $n) {
                $key.DeleteValue($n, $false)
            }
        }
    }
    finally { $key.Close() }
}

function Read-Baseline {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($baseSubKey)
    if ($null -eq $k) { return $null }
    try {
        $v = $k.GetValue($baseValueName, $null)
        if ($null -eq $v) { return $null }
        return [string]$v
    }
    finally { $k.Close() }
}

function Restore-Baseline($Json) {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($baseSubKey, $true)
    if ($null -eq $k -and $null -ne $Json) {
        $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($baseSubKey)
    }
    if ($null -eq $k) { return }
    try {
        if ($null -ne $Json) {
            $k.SetValue($baseValueName, [string]$Json, [Microsoft.Win32.RegistryValueKind]::String)
        }
        else {
            $k.DeleteValue($baseValueName, $false)
        }
    }
    finally { $k.Close() }
}

function Get-StateBundle {
    $state = Read-ProxyState
    return [pscustomobject]@{
        State    = $state
        Canon    = (Get-StateCanon $state)
        Json     = (Get-StateJson $state)
        Baseline = (Read-Baseline)
    }
}

function Get-PacValue {
    $state = Read-ProxyState
    if ($state.Contains('AutoConfigURL')) { return [string]$state['AutoConfigURL'].data }
    return '<absent>'
}

# ---------------------------------------------------------------- 启动项（HKCU Run）护栏
# 2026-12-13 lead 要求：凡触达自启/系统设置的步骤，起跑前快照 Run 键（整键导出）＋收尾回读断言
# 逐值相等。Run\Zen 是用户资产：发现被写/被改只报 FAIL 交人工，绝不自动删除。
function Get-RunKeyState {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($runSubKey)
    if ($null -eq $k) { return '<absent>' }
    try {
        $names = @($k.GetValueNames())
        [array]::Sort($names, [System.StringComparer]::OrdinalIgnoreCase)
        $parts = foreach ($n in $names) {
            $kind = [int]$k.GetValueKind($n)
            $val = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $n + '(' + $kind + ')=[' + [string]$val + ']'
        }
        return ($parts -join '; ')
    }
    finally { $k.Close() }
}

function Export-RunKey([string]$Path) {
    $full = 'HKEY_CURRENT_USER\' + $runSubKey
    $out = & reg.exe export $full $Path /y 2>&1
    if ($LASTEXITCODE -ne 0) { throw ('reg export Run 键失败（exit=' + $LASTEXITCODE + '）：' + ($out -join ' ')) }
    return $Path
}

function Assert-RunKeyUnchanged([string]$Where, [string]$ExpectedCanon, [string]$BeforeExport, [string]$AfterExport) {
    $now = Get-RunKeyState
    if ($now -ceq $ExpectedCanon) {
        Note ('[ASSERT] PASS ' + $Where + ' | HKCU Run 键逐值未变')
        return
    }
    Note ('RUN_KEY_DIFF=' + $BeforeExport + ' -> ' + $AfterExport)
    Add-Failure ('[ASSERT] FAIL ' + $Where + ' | HKCU Run 键被写入/修改（用户资产，未自动删除）：RUN_KEY_DIFF=' +
        $BeforeExport + ' -> ' + $AfterExport + ' expected=[' + $ExpectedCanon + '] actual=[' + $now + ']')
}

# ---------------------------------------------------------------- 进程/实例
function Assert-NoForeignZen([string]$Where) {
    $found = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Exe })
    if ($found.Count -gt 0) {
        $pids = ($found | ForEach-Object { $_.Id }) -join ','
        throw ("$Where 发现其它 zen-plus-rs 实例（PID=$pids）：系统代理是 HKCU 全局状态，并发会污染用例")
    }
}

function Start-ZenHidden([string]$Tag, [string]$StepDir, [string]$DataDir, [string]$CfgDir, [string[]]$ExtraArgs = @()) {
    New-Item -ItemType Directory -Force -Path $DataDir, $CfgDir | Out-Null
    $out = Join-Path $StepDir ($Tag + '.out')
    $err = Join-Path $StepDir ($Tag + '.err')
    $zenArgs = @('--start', '--hidden', '--port', '0') + $ExtraArgs
    $env:ZEN_PLUS_DATA_DIR = $DataDir
    $env:ZEN_PLUS_CONFIG_DIR = $CfgDir
    try {
        $proc = Start-Process -FilePath $Exe -ArgumentList $zenArgs -PassThru `
            -RedirectStandardOutput $out -RedirectStandardError $err -WindowStyle Hidden
    }
    finally {
        Remove-Item Env:ZEN_PLUS_DATA_DIR -ErrorAction SilentlyContinue
        Remove-Item Env:ZEN_PLUS_CONFIG_DIR -ErrorAction SilentlyContinue
    }
    $inst = [pscustomobject]@{
        Tag     = $Tag
        Kind    = 'hidden'
        Proc    = $proc
        StepDir = $StepDir
        DataDir = $DataDir
        CfgDir  = $CfgDir
        Out     = $out
        Err     = $err
        Log     = (Join-Path $DataDir 'logs\zen-plus-rs.log')
    }
    $script:instances.Add($inst)
    Note ("[INST] $Tag hidden 已启动 PID=$($proc.Id) data=$DataDir")
    return $inst
}

function Start-ZenGui([string]$Tag, [string]$StepDir, [string]$DataDir, [string]$CfgDir, [string[]]$ExtraArgs = @()) {
    New-Item -ItemType Directory -Force -Path $DataDir, $CfgDir | Out-Null
    $out = Join-Path $StepDir ($Tag + '.out')
    $err = Join-Path $StepDir ($Tag + '.err')
    $zenArgs = @('--start', '--port', '0') + $ExtraArgs
    $env:ZEN_PLUS_DATA_DIR = $DataDir
    $env:ZEN_PLUS_CONFIG_DIR = $CfgDir
    try {
        $proc = Start-Process -FilePath $Exe -ArgumentList $zenArgs -PassThru `
            -RedirectStandardOutput $out -RedirectStandardError $err
    }
    finally {
        Remove-Item Env:ZEN_PLUS_DATA_DIR -ErrorAction SilentlyContinue
        Remove-Item Env:ZEN_PLUS_CONFIG_DIR -ErrorAction SilentlyContinue
    }
    $inst = [pscustomobject]@{
        Tag     = $Tag
        Kind    = 'gui'
        Proc    = $proc
        StepDir = $StepDir
        DataDir = $DataDir
        CfgDir  = $CfgDir
        Out     = $out
        Err     = $err
        Log     = (Join-Path $DataDir 'logs\zen-plus-rs.log')
    }
    $script:instances.Add($inst)
    Note ("[INST] $Tag gui 已启动 PID=$($proc.Id) data=$DataDir")
    return $inst
}

# 说明（2026-12-13 实测）：release 版 main.rs:1 带
# `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]`，exe 是 GUI 子系统程序：
# PowerShell 的 `& exe args` 既不捕获它的 stdout/stderr，也不可靠回填 $LASTEXITCODE
# （实测 `& $Exe --quit ... *> file` 后 $LASTEXITCODE 为空、输出直接进控制台）。
# 凡需要退出码/输出的 CLI 子命令一律走 Start-Process -Wait -PassThru + 重定向。
function Invoke-ZenCli([string[]]$ZenArgs, [string]$OutFile, [string]$ErrFile) {
    $dir = Split-Path -Parent $OutFile
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $p = Start-Process -FilePath $Exe -ArgumentList $ZenArgs -PassThru -Wait `
        -RedirectStandardOutput $OutFile -RedirectStandardError $ErrFile -WindowStyle Hidden
    return [int]$p.ExitCode
}

function Quit-ZenInstance($Inst) {
    if ($Inst.Proc.HasExited) {
        return [pscustomobject]@{ QuitExit = '<already-exited>'; Exited = $true; ProcExit = $Inst.Proc.ExitCode }
    }
    $qout = Join-Path $Inst.StepDir ($Inst.Tag + '.quit.out')
    $qerr = Join-Path $Inst.StepDir ($Inst.Tag + '.quit.err')
    $quitCode = Invoke-ZenCli @('--quit', '--data-dir', $Inst.DataDir) $qout $qerr
    $exited = $Inst.Proc.WaitForExit($ExitTimeoutSec * 1000)
    $procExit = $null
    if ($exited) { $procExit = $Inst.Proc.ExitCode }
    Note ("[INST] $($Inst.Tag) --quit 退出码=$quitCode 进程已退出=$exited 进程退出码=$procExit")
    return [pscustomobject]@{ QuitExit = $quitCode; Exited = $exited; ProcExit = $procExit }
}

function Kill-ZenInstanceByPid($Inst) {
    $proc = $Inst.Proc
    if ($proc.HasExited) { Note ("[INST] $($Inst.Tag) 已退出，无需强杀"); return $true }
    $realPath = ''
    try { $realPath = (Get-Process -Id $proc.Id -ErrorAction Stop).Path } catch { $realPath = '' }
    if ($realPath -ne $Exe) {
        throw ("拒绝强杀 PID $($proc.Id)：进程路径 [$realPath] != [$Exe]（只允许按 PID 精确杀自己启动的实例）")
    }
    $kout = Join-Path $Inst.StepDir ($Inst.Tag + '.taskkill.out')
    & taskkill /PID $proc.Id /F *> $kout
    $killCode = $LASTEXITCODE
    $exited = $proc.WaitForExit(15000)
    Note ("[INST] $($Inst.Tag) taskkill /PID $($proc.Id) /F 退出码=$killCode 已退出=$exited")
    return $exited
}

function Stop-AllOurInstances([string]$Reason) {
    # 注意：本机 PowerShell 7.7.1 对 `@(List[object])` 会抛 "Argument types do not match"，
    # 直接枚举 List 即可（见 2026-12-13 实测）。
    foreach ($inst in $script:instances) {
        if ($null -eq $inst) { continue }
        if (-not $inst.Proc.HasExited) {
            Note ("[CLEAN] ($Reason) 收尾实例 $($inst.Tag) PID=$($inst.Proc.Id)")
            $null = Quit-ZenInstance $inst
            if (-not $inst.Proc.HasExited) { $null = Kill-ZenInstanceByPid $inst }
        }
    }
    $script:instances.Clear()
}

# ---------------------------------------------------------------- 日志/PAC/端口
function Wait-PacLine($Inst, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $Inst.Log) {
            $text = Get-Content -LiteralPath $Inst.Log -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
            if ($text) {
                $m = [regex]::Match($text, '已设置系统代理（PAC 模式）：(http://127\.0\.0\.1:(\d+)/proxy\.pac) → PROXY 127\.0\.0\.1:(\d+)')
                if ($m.Success) {
                    return [pscustomobject]@{
                        Url       = $m.Groups[1].Value
                        PacPort   = [int]$m.Groups[2].Value
                        ProxyPort = [int]$m.Groups[3].Value
                        Line      = $m.Value
                    }
                }
            }
        }
        if ($Inst.Proc.HasExited) { return $null }
        Start-Sleep -Milliseconds 100
    }
    return $null
}

function Wait-PacLineAfter($Inst, [string]$PriorText, [int]$TimeoutSec) {
    # 同一数据目录再启动时日志是追加的：只认 PriorText 之后新写入的 PAC 行，
    # 否则会命中崩溃实例留下的旧行（2026-12-13 实测踩过）。
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $text = Read-LogText $Inst
        if ($text.Length -gt $PriorText.Length) {
            $fresh = $text.Substring($PriorText.Length)
            $m = [regex]::Match($fresh, '已设置系统代理（PAC 模式）：(http://127\.0\.0\.1:(\d+)/proxy\.pac) → PROXY 127\.0\.0\.1:(\d+)')
            if ($m.Success) {
                return [pscustomobject]@{
                    Url       = $m.Groups[1].Value
                    PacPort   = [int]$m.Groups[2].Value
                    ProxyPort = [int]$m.Groups[3].Value
                    Line      = $m.Value
                    Fresh     = $fresh
                }
            }
        }
        if ($Inst.Proc.HasExited) { return $null }
        Start-Sleep -Milliseconds 100
    }
    return $null
}

function Read-LogText($Inst) {
    if (-not (Test-Path -LiteralPath $Inst.Log)) { return '' }
    $t = Get-Content -LiteralPath $Inst.Log -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    if ($null -eq $t) { return '' }
    return [string]$t
}

function Wait-LogNew($Inst, [string]$PriorText, [string]$Pattern, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $text = Read-LogText $Inst
        if ($text.Length -gt $PriorText.Length) {
            $fresh = $text.Substring($PriorText.Length)
            $m = [regex]::Match($fresh, $Pattern)
            if ($m.Success) { return $m.Value }
        }
        if ($Inst.Proc.HasExited) { return $null }
        Start-Sleep -Milliseconds 120
    }
    return $null
}

function Wait-FilePattern([string]$Path, [string]$Pattern, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $Path) {
            $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
            if ($text) {
                $m = [regex]::Match([string]$text, $Pattern)
                if ($m.Success) { return $m.Value }
            }
        }
        Start-Sleep -Milliseconds 120
    }
    return $null
}

function Get-PacBody([string]$Url) {
    $lastErr = ''
    for ($i = 0; $i -lt 15; $i++) {
        try {
            $req = [System.Net.WebRequest]::Create($Url)
            $req.Proxy = $null
            $req.Timeout = 5000
            $resp = $req.GetResponse()
            try {
                $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
                try { return $reader.ReadToEnd() } finally { $reader.Close() }
            }
            finally { $resp.Close() }
        }
        catch { $lastErr = $_.Exception.Message }
        Start-Sleep -Milliseconds 150
    }
    throw ("读取 PAC 内容失败（$Url）：" + $lastErr)
}

function Test-PortFree([int]$Port) {
    $listener = $null
    try {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
        $listener.Start()
        return $true
    }
    catch { return $false }
    finally { if ($null -ne $listener) { try { $listener.Stop() } catch { } } }
}

function Wait-PortFree([int]$Port, [int]$TimeoutSec) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-PortFree $Port) { return $true }
        Start-Sleep -Milliseconds 150
    }
    return $false
}

function Get-ListenerOwner([int]$Port) {
    $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $conn) { return -1 }
    return [int]$conn.OwningProcess
}

function New-OccupiedPort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    Note ("[PORT] 已占用 127.0.0.1:$port 作为冲突端口")
    return [pscustomobject]@{ Listener = $listener; Port = $port }
}

# ---------------------------------------------------------------- 配置/证书
function New-SandboxConfig([string]$CfgDir, [scriptblock]$Mutate) {
    New-Item -ItemType Directory -Force -Path $CfgDir | Out-Null
    $defaultPath = Join-Path $projRoot 'crates\zen-core\src\default-config.json'
    $cfg = Get-Content -LiteralPath $defaultPath -Raw -Encoding UTF8 | ConvertFrom-Json
    # 沙箱统一：空规则列表（不联网、启动快），端口 0（系统分配）。
    $cfg.filter.filterLists = @()
    $cfg.proxy.port = 0
    $cfg.proxy.pacPort = 0
    if ($null -ne $Mutate) { & $Mutate $cfg }
    $json = $cfg | ConvertTo-Json -Depth 32
    $path = Join-Path $CfgDir 'config.json'
    Set-Content -LiteralPath $path -Value $json -Encoding UTF8
    $upEnabled = '<absent>'
    if ($null -ne $cfg.proxy.upstream) { $upEnabled = [string]$cfg.proxy.upstream.enabled }
    Note ("[CFG] 写沙箱配置 $path（filterLists=0 proxy.port=$($cfg.proxy.port) pacPort=$($cfg.proxy.pacPort) upstream.enabled=$upEnabled）")
    return $path
}

function Get-ZenCerts {
    return @(Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -match 'Zen' })
}

function Get-CertThumbFromPem([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    $m = [regex]::Match($text, '-----BEGIN CERTIFICATE-----(?<b64>[\s\S]*?)-----END CERTIFICATE-----')
    if (-not $m.Success) { return $null }
    $b64 = ($m.Groups['b64'].Value -replace '\s', '')
    try {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,[Convert]::FromBase64String($b64))
        return $cert.Thumbprint
    }
    catch { return $null }
}

# ---------------------------------------------------------------- 步骤框架
function Invoke-Step([string]$Id, [string]$Title, [scriptblock]$Body) {
    if ($script:onlySet.Count -gt 0 -and -not $script:onlySet.Contains($Id)) {
        Note ("[STEP $Id] SKIP（-Only 未包含）")
        return
    }
    $startedAt = Get-Date
    $failBefore = $script:failures.Count
    $script:stepDir = Join-Path $script:runDir ('step' + $Id)
    New-Item -ItemType Directory -Force -Path $script:stepDir | Out-Null
    $before = Get-StateBundle
    $script:curBefore = $before
    # Run 键护栏（步级）：步前规范化快照 + 整键导出，finally 回读断言逐值相等。
    $runBefore = Get-RunKeyState
    $runBeforeExport = Join-Path $script:stepDir ('runkey_step' + $Id + '_before.reg')
    try { $null = Export-RunKey $runBeforeExport }
    catch { Note ('[STEP ' + $Id + '] Run 键导出失败：' + $_.Exception.Message); $runBeforeExport = '' }
    Note ('')
    Note ('========== [STEP ' + $Id + '] ' + $Title + ' ==========')
    Note ('[STEP ' + $Id + '] 步前状态: ' + $before.Canon)
    Note ('[STEP ' + $Id + '] 步前基准: ' + $(if ($null -eq $before.Baseline) { '<absent>' } else { $before.Baseline }))
    try {
        Assert-NoForeignZen ('STEP ' + $Id)
        & $Body
    }
    catch {
        Add-Failure ('[STEP ' + $Id + '] 异常：' + $_.Exception.Message)
        Note ('[STEP ' + $Id + '] 异常栈：' + $_.ScriptStackTrace)
    }
    finally {
        Stop-AllOurInstances ('STEP ' + $Id + ' finally')
        Restore-ProxyState $before.State
        Restore-Baseline $before.Baseline
        $after = Read-ProxyState
        Assert-Eq ('STEP ' + $Id + ' 结束时注册表五值逐值回到步前快照') $before.Canon (Get-StateCanon $after)
        $baseNow = Read-Baseline
        $baseSame = (($null -eq $baseNow -and $null -eq $before.Baseline) -or ($baseNow -ceq $before.Baseline))
        Assert-True ('STEP ' + $Id + ' 结束时全局基准逐值回到步前') $baseSame ('expected=[' + [string]$before.Baseline + '] actual=[' + [string]$baseNow + ']')
        $runAfterExport = Join-Path $script:stepDir ('runkey_step' + $Id + '_after.reg')
        try { $null = Export-RunKey $runAfterExport }
        catch { Note ('[STEP ' + $Id + '] Run 键收尾导出失败：' + $_.Exception.Message); $runAfterExport = '' }
        Assert-RunKeyUnchanged ('STEP ' + $Id) $runBefore $runBeforeExport $runAfterExport
        $step = [pscustomobject]@{
            Id         = $Id
            Title      = $Title
            Failures   = ($script:failures.Count - $failBefore)
            DurationMs = [int]((Get-Date) - $startedAt).TotalMilliseconds
        }
        $script:stepResults.Add($step)
        Note ('[STEP ' + $Id + '] END failures+=' + $step.Failures + ' durationMs=' + $step.DurationMs)
    }
}

# ---------------------------------------------------------------- dry 计划
function Show-DryPlan {
    Note '[DRY] 未执行任何写操作；加 -Run 才真正跑矩阵。'
    Note ('[DRY] exe=' + $Exe)
    if (Test-Path -LiteralPath $Exe) {
        $h = Get-FileHash -LiteralPath $Exe -Algorithm SHA256
        $i = Get-Item -LiteralPath $Exe
        Note ('[DRY] exe size=' + $i.Length + ' mtime=' + $i.LastWriteTime + ' sha256=' + $h.Hash)
        if ($ExpectShaPrefix) {
            Note ('[DRY] 期望 sha256 前缀=' + $ExpectShaPrefix + ' 匹配=' + $h.Hash.StartsWith($ExpectShaPrefix))
        }
    }
    else { Note ('[DRY] exe 不存在：' + $Exe) }
    Note ('[DRY] 证据目录父级=' + $(if ($OutRoot) { $OutRoot } else { (Join-Path $projRoot '测试临时\sysproxy_regress_20261213') }))
    $cur = Get-StateBundle
    Note ('[DRY] 起跑状态: ' + $cur.Canon)
    Note ('[DRY] 起跑基准: ' + $(if ($null -eq $cur.Baseline) { '<absent>' } else { $cur.Baseline }))
    Note '[DRY] 步骤：'
    Note '  0  preflight：exe sha256 前缀 / 无其它实例 / 起跑不是 Zen 形状 PAC / 证书基线'
    Note '  1  CLI 起停：hidden 起 → 五键断言 + PAC 内容 return "PROXY 127.0.0.1:<port>" + 端口归属 → --quit → 五键逐值还原'
    Note '  1B GUI 启动路径：--start 自动启动（不点鼠标）→ PAC 写入 → --quit → 逐值还原'
    Note '  2  两实例交错退出（A先退/B先退各一轮）→ 每步 PAC 记录 → 最终 = 用户原值'
    Note '  3  强杀自愈：taskkill /PID /F → 残留+端口无监听+快照/基准 → 再启动自愈日志 → 最终还原'
    Note '  4  证书：根库 Zen 恰 2 张 + cert_audit.ps1 CERT_AUDIT=PASS + --ca-status 0'
    Note '  4b PAC 端口被占：CLI 退出码 1 + 日志 ERROR/回滚 + 代理端口无监听 + PAC 未写入 + 无快照'
    Note '  4c 正常路径：CLI 写 PAC → --quit → 进程退出码 0'
    Note '  5  失败路径：5a 代理端口占用 / 5b PAC 端口占用（同 4b 语义重复验证）/ 5c 上游死端口 / 5d GUI 启动回滚'
    Note '  每步与全程：HKCU Run 键整键导出快照 + 回读逐值断言（被写/被改 → RUN_KEY_DIFF=… 并 FAIL）'
    Note '  每步 finally：按步前快照逐值还原 + 回读断言；全程结束再按起跑快照还原一次'
    Note '  末行输出 SYSPROXY_REGRESS=PASS|FAIL，退出码 0/1'
    Note '[DRY] 判定：dry 模式不产生 PASS/FAIL'
    Write-Output 'SYSPROXY_REGRESS=DRY-RUN'
}

# ================================================================ 主流程
if (-not $Run) {
    Show-DryPlan
    exit 0
}

if (-not $OutRoot) { $OutRoot = Join-Path $projRoot '测试临时\sysproxy_regress_20261213' }
$script:runDir = Join-Path $OutRoot (Get-Date -Format 'yyyyMMdd-HHmmss')
New-Item -ItemType Directory -Force -Path $script:runDir | Out-Null
$script:reportPath = Join-Path $script:runDir 'report.txt'
Note ('[RUN] 证据目录=' + $script:runDir)
Note ('[RUN] 被测 exe=' + $Exe + ' 期望 sha256 前缀=' + $ExpectShaPrefix)

$globalBefore = Get-StateBundle
Note ('[RUN] 起跑状态=' + $globalBefore.Canon)
Note ('[RUN] 起跑基准=' + $(if ($null -eq $globalBefore.Baseline) { '<absent>' } else { $globalBefore.Baseline }))
# Run 键全程护栏：整键导出 + 规范化快照；收尾在 GLOBAL finally 回读断言逐值相等。
$script:runKeyCanon = Get-RunKeyState
$script:runKeyBeforeExport = Join-Path $script:runDir 'runkey_global_before.reg'
try { $null = Export-RunKey $script:runKeyBeforeExport }
catch { Add-Failure ('[GLOBAL] Run 键整键导出失败（护栏不完整）：' + $_.Exception.Message); $script:runKeyBeforeExport = '' }
Note ('[RUN] Run 键起跑快照=' + $script:runKeyCanon)

$exitCode = 1
try {
    # ------------------------------------------------------------ STEP 0
    Invoke-Step '0' 'preflight：被测字节 / 环境干净 / 起跑状态' {
        $before = $script:curBefore
        $exists = Test-Path -LiteralPath $Exe
        Assert-True 'exe 存在' $exists ('path=' + $Exe)
        if (-not $exists) { $script:abort = $true; return }
        $hash = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash
        $item = Get-Item -LiteralPath $Exe
        Note ('[PREFLIGHT] exe size=' + $item.Length + ' mtime=' + $item.LastWriteTime + ' sha256=' + $hash)
        if ($ExpectShaPrefix) {
            Assert-True 'exe sha256 前缀匹配验收对象' ($hash.StartsWith($ExpectShaPrefix)) ('expected prefix=' + $ExpectShaPrefix + ' actual=' + $hash)
            if (-not $hash.StartsWith($ExpectShaPrefix)) { $script:abort = $true }
        }
        $foreign = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Exe })
        Assert-True '起跑前没有其它 zen-plus-rs 实例' ($foreign.Count -eq 0) ('count=' + $foreign.Count)
        if ($foreign.Count -gt 0) { $script:abort = $true }
        $ac = Get-PacValue
        $zenShaped = ($ac -match $zenPacPattern)
        Assert-True '起跑前 AutoConfigURL 不是 Zen 形状 PAC（否则先人工 --restore-system）' (-not $zenShaped) ('AutoConfigURL=' + $ac)
        if ($zenShaped) { $script:abort = $true }
        $certs = @(Get-ZenCerts)
        $script:certBaseline = @($certs | ForEach-Object { $_.Thumbprint })
        Note ('[PREFLIGHT] 根库 Zen 证书张数=' + $certs.Count + ' 指纹=' + ($script:certBaseline -join ','))
        Assert-Eq '起跑前根库 Zen 证书张数' 2 $certs.Count
        $sharedPem = Join-Path $env:LOCALAPPDATA 'Zen\ca\rootCA.pem'
        $sharedThumb = Get-CertThumbFromPem $sharedPem
        Note ('[PREFLIGHT] 共享 CA PEM=' + $sharedPem + ' 指纹=' + $(if ($sharedThumb) { $sharedThumb } else { '<missing>' }))
        Assert-True '共享 CA PEM 存在' ($null -ne $sharedThumb) ('path=' + $sharedPem)
        if ($sharedThumb) {
            Assert-True '共享 CA 指纹在根库' ($script:certBaseline -contains $sharedThumb) ('thumb=' + $sharedThumb)
        }
        Assert-True 'Go 原版 Zen 证书在根库（2C88BCA687B112EFF9A9FB2863B0C9D22579DC8D）' `
            ($script:certBaseline -contains '2C88BCA687B112EFF9A9FB2863B0C9D22579DC8D') ('thumbs=' + ($script:certBaseline -join ','))
    }
    if ($script:abort) {
        Note '[RUN] preflight 未通过（或被测字节不符），跳过矩阵步骤'
    }
    else {
        # ------------------------------------------------------------ STEP 1 CLI 起停
        Invoke-Step '1' 'CLI 起停：--start --hidden 写 PAC / --quit 逐值还原' {
            $before = $script:curBefore
            $dataDir = Join-Path $script:stepDir 'instA\data'
            $cfgDir = Join-Path $script:stepDir 'instA\cfg'
            $null = New-SandboxConfig $cfgDir $null
            $inst = Start-ZenHidden 's1a' $script:stepDir $dataDir $cfgDir
            $pac = Wait-PacLine $inst $StartTimeoutSec
            Assert-True 'hidden 启动后写出 PAC 行' ($null -ne $pac) ('log=' + $inst.Log)
            if ($null -eq $pac) {
                Note ('[STEP 1] stdout=' + (Get-Content -LiteralPath $inst.Out -Raw -ErrorAction SilentlyContinue))
                Note ('[STEP 1] stderr=' + (Get-Content -LiteralPath $inst.Err -Raw -ErrorAction SilentlyContinue))
                return
            }
            Note ('[STEP 1] PAC=' + $pac.Url + ' pacPort=' + $pac.PacPort + ' proxyPort=' + $pac.ProxyPort)
            Note-Timeline ('S1 起 A：PAC_A=' + $pac.Url + ' proxyPort=' + $pac.ProxyPort)

            # 五键（起跑前基线 vs 接管中）
            $during = Read-ProxyState
            Note ('[STEP 1] 接管中状态=' + (Get-StateCanon $during))
            Assert-Eq '接管中 AutoConfigURL = 本实例 PAC' $pac.Url $during['AutoConfigURL'].data
            Assert-Eq '接管中 ProxyEnable = 0（PAC 模式）' 0 $during['ProxyEnable'].data
            Assert-True '接管中 ProxyServer 不存在' (-not $during.Contains('ProxyServer'))
            Assert-True '接管中 ProxyOverride 不存在' (-not $during.Contains('ProxyOverride'))
            if ($before.State.Contains('AutoDetect')) {
                Assert-Eq '接管中 AutoDetect 保持起跑前值' $before.State['AutoDetect'].data $during['AutoDetect'].data
            }
            else {
                Assert-True '接管中 AutoDetect 仍不存在' (-not $during.Contains('AutoDetect'))
            }
            Assert-True 'PAC URL 形状为标准 zen 形状' ($pac.Url -match $zenPacPattern) ('url=' + $pac.Url)
            Assert-True 'PAC 端口不是代理端口（PAC 服务独立）' ($pac.PacPort -ne $pac.ProxyPort) ('pac=' + $pac.PacPort + ' proxy=' + $pac.ProxyPort)

            # PAC 内容：return "PROXY 127.0.0.1:<代理端口>"
            $body = Get-PacBody $pac.Url
            Note ('[STEP 1] PAC 内容长度=' + $body.Length)
            Assert-True ('PAC 内容含 return "PROXY 127.0.0.1:' + $pac.ProxyPort + '"') `
                ($body.Contains('return "PROXY 127.0.0.1:' + $pac.ProxyPort + '"')) ('pacUrl=' + $pac.Url)
            Assert-True 'PAC 内容含 FindProxyForURL' ($body.Contains('FindProxyForURL')) ''

            # 端口归属：PAC 端口与代理端口都归本实例 PID
            $pacOwner = Get-ListenerOwner $pac.PacPort
            $proxyOwner = Get-ListenerOwner $pac.ProxyPort
            Assert-Eq 'PAC 端口监听者 = 本实例 PID' $inst.Proc.Id $pacOwner
            Assert-Eq '代理端口监听者 = 本实例 PID' $inst.Proc.Id $proxyOwner

            # 快照/基准（供步骤 3 的强杀自愈用；本步只断言存在）
            $snapFile = Join-Path $dataDir 'sysproxy-backup.json'
            Assert-True '数据目录已写 sysproxy-backup.json 快照' (Test-Path -LiteralPath $snapFile) ('path=' + $snapFile)
            $baseDuring = Read-Baseline
            Assert-True '接管中写了全局用户原值基准' ($null -ne $baseDuring) ('baseline=' + [string]$baseDuring)
            Note ('[STEP 1] 接管中基准=' + [string]$baseDuring)

            # --quit 还原
            $q = Quit-ZenInstance $inst
            Assert-Eq '--quit 退出码' 0 $q.QuitExit
            Assert-True '实例进程在退出超时内退出' $q.Exited ('exited=' + $q.Exited)
            Assert-Eq '实例进程退出码' 0 $q.ProcExit
            Start-Sleep -Milliseconds 300
            $after = Read-ProxyState
            Note ('[STEP 1] 退出后状态=' + (Get-StateCanon $after))
            Assert-Eq '退出后五键逐值回到起跑前（含类型）' $before.Canon (Get-StateCanon $after)
            Assert-True '退出后快照文件已删除' (-not (Test-Path -LiteralPath $snapFile)) ('path=' + $snapFile)
            $baseAfter = Read-Baseline
            Assert-True '退出后全局基准不残留（干净状态）' ($null -eq $baseAfter) ('baseline=' + [string]$baseAfter)
            Assert-True '退出后 PAC 端口无监听' (Wait-PortFree $pac.PacPort 5) ('port=' + $pac.PacPort)
            Assert-True '退出后代理端口无监听' (Wait-PortFree $pac.ProxyPort 5) ('port=' + $pac.ProxyPort)
            $logText = Read-LogText $inst
            Assert-True '日志含 sysproxy: set AutoConfigURL=' ($logText.Contains('sysproxy: set AutoConfigURL=')) ''
            Assert-True '日志含已清除系统代理' ($logText.Contains('已清除系统代理')) ''
            Note-Timeline ('S1 退 A：PAC=' + (Get-PacValue) + '（应=起跑前）')
        }

        # ------------------------------------------------------------ STEP 1B GUI 启动路径
        if (-not $SkipGui) {
            Invoke-Step '1B' 'GUI 启动路径（--start 自动启动，不点鼠标）：写 PAC 并回滚还原' {
                $before = $script:curBefore
                $dataDir = Join-Path $script:stepDir 'gui\data'
                $cfgDir = Join-Path $script:stepDir 'gui\cfg'
                $null = New-SandboxConfig $cfgDir $null
                $inst = Start-ZenGui 's1b' $script:stepDir $dataDir $cfgDir
                $pac = Wait-PacLine $inst $GuiTimeoutSec
                Assert-True 'GUI --start（走 app.rs spawn_start）写出 PAC 行' ($null -ne $pac) ('log=' + $inst.Log)
                if ($null -eq $pac) {
                    Note ('[STEP 1B] stderr=' + (Get-Content -LiteralPath $inst.Err -Raw -ErrorAction SilentlyContinue))
                    return
                }
                Note ('[STEP 1B] PAC=' + $pac.Url + ' pacPort=' + $pac.PacPort + ' proxyPort=' + $pac.ProxyPort)
                Note-Timeline ('S1B GUI 起：PAC=' + $pac.Url)
                $during = Read-ProxyState
                Assert-Eq 'GUI 启动后 AutoConfigURL = 本实例 PAC（修复点 app.rs:876-897 生效）' $pac.Url $during['AutoConfigURL'].data
                Assert-Eq 'GUI 启动后 ProxyEnable = 0' 0 $during['ProxyEnable'].data
                Assert-True 'GUI 启动后 PAC 端口归本实例 PID' ((Get-ListenerOwner $pac.PacPort) -eq $inst.Proc.Id) ('owner=' + (Get-ListenerOwner $pac.PacPort) + ' pid=' + $inst.Proc.Id)
                $body = Get-PacBody $pac.Url
                Assert-True 'GUI 路径 PAC 内容指向本实例代理端口' ($body.Contains('return "PROXY 127.0.0.1:' + $pac.ProxyPort + '"')) ''
                $q = Quit-ZenInstance $inst
                Assert-Eq 'GUI --quit 退出码' 0 $q.QuitExit
                Assert-True 'GUI 进程在退出超时内退出' $q.Exited ('exited=' + $q.Exited)
                Assert-Eq 'GUI 进程退出码' 0 $q.ProcExit
                Start-Sleep -Milliseconds 300
                Assert-Eq 'GUI 退出后五键逐值回到起跑前（含类型）' $before.Canon (Get-StateCanon (Read-ProxyState))
                Assert-True 'GUI 退出后 PAC 端口无监听' (Wait-PortFree $pac.PacPort 5) ('port=' + $pac.PacPort)
                Note-Timeline ('S1B GUI 退：PAC=' + (Get-PacValue) + '（应=起跑前）')
            }
        }
        else { Note '[STEP 1B] SKIP（-SkipGui）' }

        # ------------------------------------------------------------ STEP 2 两实例交错退出
        Invoke-Step '2' '两实例交错退出：A先退 / B先退 两轮，最终回到用户原值' {
            $before = $script:curBefore

            function Invoke-DualRound([string]$RoundTag, [bool]$QuitAFirst) {
                $roundDir = Join-Path $script:stepDir $RoundTag
                New-Item -ItemType Directory -Force -Path $roundDir | Out-Null
                $stepBefore = Get-StateBundle
                $cfgA = Join-Path $roundDir 'A\cfg'
                $cfgB = Join-Path $roundDir 'B\cfg'
                $null = New-SandboxConfig $cfgA $null
                $null = New-SandboxConfig $cfgB $null
                $instA = Start-ZenHidden ($RoundTag + '-A') $roundDir (Join-Path $roundDir 'A\data') $cfgA
                $pacA = Wait-PacLine $instA $StartTimeoutSec
                Assert-True ($RoundTag + ': A 写出 PAC') ($null -ne $pacA) ''
                if ($null -eq $pacA) { return }
                Assert-Eq ($RoundTag + ': A 起后 AutoConfigURL=PAC_A') $pacA.Url (Get-PacValue)
                Note-Timeline ($RoundTag + ' A 起：PAC_A=' + $pacA.Url)
                $instB = Start-ZenHidden ($RoundTag + '-B') $roundDir (Join-Path $roundDir 'B\data') $cfgB
                $pacB = Wait-PacLine $instB $StartTimeoutSec
                Assert-True ($RoundTag + ': B 写出 PAC') ($null -ne $pacB) ''
                if ($null -eq $pacB) { return }
                Assert-Eq ($RoundTag + ': B 起后 AutoConfigURL=PAC_B（B 覆盖 A）') $pacB.Url (Get-PacValue)
                Assert-True ($RoundTag + ': PAC_A != PAC_B') ($pacA.Url -ne $pacB.Url) ('A=' + $pacA.Url + ' B=' + $pacB.Url)
                Note-Timeline ($RoundTag + ' B 起：PAC_B=' + $pacB.Url)

                $logA = Read-LogText $instA
                $logB = Read-LogText $instB
                if ($QuitAFirst) {
                    $qA = Quit-ZenInstance $instA
                    Assert-Eq ($RoundTag + ': A --quit 退出码') 0 $qA.QuitExit
                    Assert-True ($RoundTag + ': A 已退出') $qA.Exited ''
                    Start-Sleep -Milliseconds 400
                    $afterA = Get-PacValue
                    Note-Timeline ($RoundTag + ' A 先退：PAC=' + $afterA + '（应=PAC_B）')
                    Assert-Eq ($RoundTag + ': A 先退后 PAC 仍=B（CAS 跳过另一实例）') $pacB.Url $afterA
                    Assert-True ($RoundTag + ': A 的快照已删除（留给 B 还原）') (-not (Test-Path -LiteralPath (Join-Path $roundDir 'A\data\sysproxy-backup.json'))) ''
                    $logA = Read-LogText $instA
                    Assert-True ($RoundTag + ': A 日志含「退出还原跳过（当前值属于另一 Zen 实例）」') ($logA.Contains('退出还原跳过（当前值属于另一 Zen 实例）')) ''
                    $qB = Quit-ZenInstance $instB
                    Assert-Eq ($RoundTag + ': B --quit 退出码') 0 $qB.QuitExit
                    Assert-True ($RoundTag + ': B 已退出') $qB.Exited ''
                    Start-Sleep -Milliseconds 400
                    $final = Get-PacValue
                    Note-Timeline ($RoundTag + ' B 后退：PAC=' + $final + '（应=用户原值）')
                    $expectBase = '<absent>'
                    if ($stepBefore.State.Contains('AutoConfigURL')) { $expectBase = [string]$stepBefore.State['AutoConfigURL'].data }
                    Assert-Eq ($RoundTag + ': 最终 PAC=用户原值（不是 A/B 任一）') $expectBase $final
                }
                else {
                    $qB = Quit-ZenInstance $instB
                    Assert-Eq ($RoundTag + ': B --quit 退出码') 0 $qB.QuitExit
                    Assert-True ($RoundTag + ': B 已退出') $qB.Exited ''
                    Start-Sleep -Milliseconds 400
                    $afterB = Get-PacValue
                    Note-Timeline ($RoundTag + ' B 先退：PAC=' + $afterB + '（应=用户原值）')
                    $expectBase = $null
                    if ($stepBefore.State.Contains('AutoConfigURL')) { $expectBase = [string]$stepBefore.State['AutoConfigURL'].data } else { $expectBase = '<absent>' }
                    Assert-Eq ($RoundTag + ': B 先退后 PAC=用户原值') $expectBase $afterB
                    $qA = Quit-ZenInstance $instA
                    Assert-Eq ($RoundTag + ': A --quit 退出码') 0 $qA.QuitExit
                    Assert-True ($RoundTag + ': A 已退出') $qA.Exited ''
                    Start-Sleep -Milliseconds 400
                    $final = Get-PacValue
                    Note-Timeline ($RoundTag + ' A 后退：PAC=' + $final + '（应=用户原值，A 不覆盖）')
                    $logA = Read-LogText $instA
                    Assert-Eq ($RoundTag + ': 最终 PAC=用户原值') $expectBase $final
                    Assert-True ($RoundTag + ': A 日志含退出跳过（用户原值非 Zen 形状）') (($logA.Contains('退出还原跳过')) -or ($logA.Contains('当前值既不是本实例写入'))) ''
                }
                Assert-Eq ($RoundTag + ': 最终五键逐值=用户原值') $before.Canon (Get-StateCanon (Read-ProxyState))
                Assert-True ($RoundTag + ': 最终无快照残留') (-not (Test-Path -LiteralPath (Join-Path $roundDir 'A\data\sysproxy-backup.json')) -and -not (Test-Path -LiteralPath (Join-Path $roundDir 'B\data\sysproxy-backup.json'))) ''
                Assert-True ($RoundTag + ': 最终全局基准不残留') ($null -eq (Read-Baseline)) ('baseline=' + [string](Read-Baseline))
            }

            Invoke-DualRound 'round1-Afirst' $true
            Invoke-DualRound 'round2-Bfirst' $false
        }

        # ------------------------------------------------------------ STEP 3 强杀自愈
        Invoke-Step '3' '强杀自愈：taskkill /PID /F 后残留可检测，再启动按快照/基准自愈' {
            $before = $script:curBefore

            # ---- 3a：同一数据目录（快照自愈路径）
            $dirK = Join-Path $script:stepDir 'killA'
            $cfgK = Join-Path $dirK 'cfg'
            $dataK = Join-Path $dirK 'data'
            $null = New-SandboxConfig $cfgK $null
            $instK = Start-ZenHidden 's3a-kill' $dirK $dataK $cfgK
            $pacK = Wait-PacLine $instK $StartTimeoutSec
            Assert-True '3a: 强杀前实例写出 PAC' ($null -ne $pacK) ''
            if ($null -eq $pacK) { return }
            Note-Timeline ('S3a 起 K：PAC_K=' + $pacK.Url)
            Assert-Eq '3a: 强杀前 AutoConfigURL=PAC_K' $pacK.Url (Get-PacValue)
            $logK = Read-LogText $instK
            $killed = Kill-ZenInstanceByPid $instK
            Assert-True '3a: taskkill /PID /F 后进程消失' ($killed -and $instK.Proc.HasExited) ''
            Start-Sleep -Milliseconds 500
            Assert-Eq '3a: 强杀后注册表仍残留 PAC_K（模拟崩溃现场）' $pacK.Url (Get-PacValue)
            Assert-True '3a: 强杀后 PAC 端口无监听（自愈判据之一）' (Wait-PortFree $pacK.PacPort 10) ('port=' + $pacK.PacPort)
            $snapK = Join-Path $dataK 'sysproxy-backup.json'
            Assert-True '3a: 强杀后数据目录仍有快照' (Test-Path -LiteralPath $snapK) ('path=' + $snapK)
            Assert-True '3a: 强杀后全局基准仍存在' ($null -ne (Read-Baseline)) ('baseline=' + [string](Read-Baseline))

            # 同数据目录再启动：应检测「有快照」并自愈
            $priorK = Read-LogText $instK
            $instK2 = Start-ZenHidden 's3a-heal' $dirK $dataK $cfgK
            $pacK2 = Wait-PacLineAfter $instK2 $priorK $StartTimeoutSec
            Assert-True '3a: 再启动后写出新 PAC' ($null -ne $pacK2) ''
            if ($null -eq $pacK2) { return }
            $freshK = $pacK2.Fresh
            Assert-True '3a: 自愈日志含「检测到上次未还原的系统代理设置」' ($freshK.Contains('检测到上次未还原的系统代理设置')) ''
            Assert-True '3a: 自愈日志含「已按快照还原用户原系统代理设置（自愈）」' ($freshK.Contains('已按快照还原用户原系统代理设置（自愈）')) ''
            Assert-True '3a: 新 PAC != 崩溃实例 PAC' ($pacK2.Url -ne $pacK.Url) ('old=' + $pacK.Url + ' new=' + $pacK2.Url)
            Assert-Eq '3a: 再启动接管后 AutoConfigURL=新 PAC' $pacK2.Url (Get-PacValue)
            Note-Timeline ('S3a 自愈后再起：PAC=' + $pacK2.Url)
            $qK2 = Quit-ZenInstance $instK2
            Assert-Eq '3a: 自愈实例 --quit 退出码' 0 $qK2.QuitExit
            Assert-True '3a: 自愈实例已退出' $qK2.Exited ''
            Start-Sleep -Milliseconds 400
            Assert-Eq '3a: 退出后五键逐值回到用户原值' $before.Canon (Get-StateCanon (Read-ProxyState))
            Note-Timeline ('S3a 退：PAC=' + (Get-PacValue) + '（应=用户原值）')

            # ---- 3b：不同数据目录（无快照 → 全局基准残迹自愈路径）
            $dirC = Join-Path $script:stepDir 'killB\C'
            $cfgC = Join-Path $dirC 'cfg'
            $dataC = Join-Path $dirC 'data'
            $null = New-SandboxConfig $cfgC $null
            $instC = Start-ZenHidden 's3b-kill' $dirC $dataC $cfgC
            $pacC = Wait-PacLine $instC $StartTimeoutSec
            Assert-True '3b: 强杀前实例写出 PAC' ($null -ne $pacC) ''
            if ($null -eq $pacC) { return }
            Note-Timeline ('S3b 起 C：PAC_C=' + $pacC.Url)
            $null = Kill-ZenInstanceByPid $instC
            Start-Sleep -Milliseconds 500
            Assert-Eq '3b: 强杀后注册表仍残留 PAC_C' $pacC.Url (Get-PacValue)
            Assert-True '3b: 强杀后 PAC 端口无监听' (Wait-PortFree $pacC.PacPort 10) ('port=' + $pacC.PacPort)
            Assert-True '3b: 强杀后全局基准仍存在' ($null -ne (Read-Baseline)) ('baseline=' + [string](Read-Baseline))

            $dirD = Join-Path $script:stepDir 'killB\D'
            $cfgD = Join-Path $dirD 'cfg'
            $dataD = Join-Path $dirD 'data'
            $null = New-SandboxConfig $cfgD $null
            $instD = Start-ZenHidden 's3b-heal' $dirD $dataD $cfgD
            $pacD = Wait-PacLine $instD $StartTimeoutSec
            Assert-True '3b: 新数据目录实例写出 PAC' ($null -ne $pacD) ''
            if ($null -eq $pacD) { return }
            $logD = Read-LogText $instD
            Assert-True '3b: 自愈日志含「按全局基准还原用户原设置」' ($logD.Contains('按全局基准还原用户原设置')) ''
            Assert-True '3b: 自愈日志含「系统代理残留自愈」' ($logD.Contains('系统代理残留自愈')) ''
            Assert-True '3b: 自愈日志含 restored_from_baseline=true' ($logD.Contains('restored_from_baseline=true')) ''
            Assert-True '3b: 新 PAC != 崩溃实例 PAC' ($pacD.Url -ne $pacC.Url) ('old=' + $pacC.Url + ' new=' + $pacD.Url)
            Note-Timeline ('S3b 自愈后再起：PAC=' + $pacD.Url)
            $qD = Quit-ZenInstance $instD
            Assert-Eq '3b: 自愈实例 --quit 退出码' 0 $qD.QuitExit
            Assert-True '3b: 自愈实例已退出' $qD.Exited ''
            Start-Sleep -Milliseconds 400
            Assert-Eq '3b: 退出后五键逐值回到用户原值' $before.Canon (Get-StateCanon (Read-ProxyState))
            Note-Timeline ('S3b 退：PAC=' + (Get-PacValue) + '（应=用户原值）')
        }

        # ------------------------------------------------------------ STEP 4 证书
        Invoke-Step '4' '证书：根库 Zen 恰 2 张 + cert_audit.ps1 PASS + --ca-status 0' {
            $before = $script:curBefore
            $certs = @(Get-ZenCerts)
            Note ('[STEP 4] 根库 Zen 证书：')
            foreach ($c in $certs) {
                Note ('  thumb=' + $c.Thumbprint + ' subject=' + $c.Subject + ' notBefore=' + $c.NotBefore.ToString('yyyy-MM-dd'))
            }
            Assert-Eq '根库 Zen 证书张数 = 2' 2 $certs.Count
            $thumbs = @($certs | ForEach-Object { $_.Thumbprint })
            Assert-True 'Go 原版那张在根库' ($thumbs -contains '2C88BCA687B112EFF9A9FB2863B0C9D22579DC8D') ('thumbs=' + ($thumbs -join ','))
            $sharedPem = Join-Path $env:LOCALAPPDATA 'Zen\ca\rootCA.pem'
            $sharedThumb = Get-CertThumbFromPem $sharedPem
            Assert-True '共享 CA 那张在根库' ($null -ne $sharedThumb -and ($thumbs -contains $sharedThumb)) ('shared=' + [string]$sharedThumb)

            $auditScript = Join-Path $projRoot 'scripts\cert_audit.ps1'
            Assert-True 'cert_audit.ps1 存在' (Test-Path -LiteralPath $auditScript) ('path=' + $auditScript)
            $auditOut = Join-Path $script:stepDir 'cert_audit.out.txt'
            & pwsh -NoProfile -ExecutionPolicy Bypass -File $auditScript *> $auditOut
            $auditExit = $LASTEXITCODE
            $auditLines = @(Get-Content -LiteralPath $auditOut -Encoding UTF8 -ErrorAction SilentlyContinue)
            $lastAudit = ($auditLines | Where-Object { $_ -match '^CERT_AUDIT=' } | Select-Object -Last 1)
            Note ('[STEP 4] cert_audit exit=' + $auditExit + ' lastLine=' + $lastAudit)
            Assert-Eq 'cert_audit.ps1 退出码' 0 $auditExit
            Assert-Eq 'cert_audit.ps1 末行 CERT_AUDIT=PASS' 'CERT_AUDIT=PASS' $lastAudit

            $caOut = Join-Path $script:stepDir 'ca_status.out.txt'
            $caErr = Join-Path $script:stepDir 'ca_status.err.txt'
            $caExit = Invoke-ZenCli @('--ca-status') $caOut $caErr
            Note ('[STEP 4] --ca-status exit=' + $caExit + ' out=' + (Get-Content -LiteralPath $caOut -Raw -Encoding UTF8 -ErrorAction SilentlyContinue))
            Assert-Eq '--ca-status 退出码 0（共享 CA 已安装）' 0 $caExit
            Assert-True '--ca-status 文案含「已安装」' ((Get-Content -LiteralPath $caOut -Raw -Encoding UTF8 -ErrorAction SilentlyContinue) -match 'CA 已安装') ''
            Assert-Eq '本步未改变根库 Zen 证书张数' 2 (@(Get-ZenCerts).Count)
        }

        # ------------------------------------------------------------ STEP 4b PAC 端口被占（R1 修复验收）
        Invoke-Step '4b' 'PAC 端口被占：CLI 显式失败（退出码≠0）+ 代理已回滚 + PAC 未写入' {
            $before = $script:curBefore
            $occ = New-OccupiedPort
            try {
                $dataDir = Join-Path $script:stepDir 'pacocc\data'
                $cfgDir = Join-Path $script:stepDir 'pacocc\cfg'
                $pacPort = $occ.Port
                $null = New-SandboxConfig $cfgDir { param($cfg) $cfg.proxy.pacPort = $pacPort }
                $inst = Start-ZenHidden 's4b' $script:stepDir $dataDir $cfgDir
                $errHit = Wait-FilePattern $inst.Err '设置系统代理失败' $StartTimeoutSec
                $errText = [string](Get-Content -LiteralPath $inst.Err -Raw -Encoding UTF8 -ErrorAction SilentlyContinue)
                Assert-True '4b: stderr 明示「设置系统代理失败」' ($null -ne $errHit) ('stderr=' + $errText)
                Assert-True '4b: stderr 含 ERROR 语义「已回滚停止代理」' ($errText -match '已回滚停止代理') ('stderr=' + $errText)
                $exited = $inst.Proc.WaitForExit($StartTimeoutSec * 1000)
                Assert-True '4b: 设 PAC 失败后进程在超时内退出（未挂起、未继续服务）' $exited ('pid=' + $inst.Proc.Id)
                $procExit = $null
                if ($exited) { $procExit = $inst.Proc.ExitCode }
                Assert-Eq '4b: 退出码 = 1（≠0，脚本能据此判失败）' 1 $procExit
                $logText = Read-LogText $inst
                Assert-True '4b: 日志有 ERROR 行「hidden 模式设置系统代理失败」' ($logText -match 'hidden 模式设置系统代理失败') ('log=' + $inst.Log)
                Assert-True '4b: 日志记录回滚动作（回滚停止代理）' ($logText -match '回滚停止代理') ''
                Assert-True '4b: 日志无「已设置系统代理（PAC 模式）」' (-not $logText.Contains('已设置系统代理（PAC 模式）')) ''
                Assert-True '4b: 日志无 set AutoConfigURL（PAC 未写入）' (-not $logText.Contains('set AutoConfigURL')) ''
                Assert-Eq '4b: 注册表未被写 PAC（五键=起跑前）' $before.Canon (Get-StateCanon (Read-ProxyState))
                Assert-True '4b: 数据目录无 sysproxy 快照残留' (-not (Test-Path -LiteralPath (Join-Path $dataDir 'sysproxy-backup.json'))) ''
                $mPort = [regex]::Match($logText, '代理启动完成：监听 127\.0\.0\.1:(\d+)')
                if ($mPort.Success) {
                    $proxyPort = [int]$mPort.Groups[1].Value
                    Assert-True ('4b: 回滚后代理端口 ' + $proxyPort + ' 无监听') (Wait-PortFree $proxyPort 8) ('port=' + $proxyPort)
                }
                else { Note '[STEP 4b] 日志未出现「代理启动完成」行（回滚前代理可能未起）；仅按退出码+注册表判定' }
                Assert-True '4b: PAC 端口仍被脚本占用（产品没抢到）' ((Get-ListenerOwner $pacPort) -ne $inst.Proc.Id) ''
                Note-Timeline ('S4b PAC 端口占用：exit=' + [string]$procExit + ' PAC=' + (Get-PacValue) + '（应=起跑前）')
            }
            finally { $occ.Listener.Stop() }
        }

        # ------------------------------------------------------------ STEP 4c 正常路径退出码仍为 0
        Invoke-Step '4c' '正常路径：CLI --start --hidden 写 PAC → --quit → 进程退出码 0' {
            $before = $script:curBefore
            $dataDir = Join-Path $script:stepDir 'ok\data'
            $cfgDir = Join-Path $script:stepDir 'ok\cfg'
            $null = New-SandboxConfig $cfgDir $null
            $inst = Start-ZenHidden 's4c' $script:stepDir $dataDir $cfgDir
            $pac = Wait-PacLine $inst $StartTimeoutSec
            Assert-True '4c: 正常路径写出 PAC 行' ($null -ne $pac) ('log=' + $inst.Log)
            if ($null -eq $pac) { return }
            $q = Quit-ZenInstance $inst
            Assert-Eq '4c: --quit 退出码' 0 $q.QuitExit
            Assert-True '4c: 进程在超时内退出' $q.Exited ''
            Assert-Eq '4c: 进程退出码 = 0（成功路径不因 R1 回滚语义而变非 0）' 0 $q.ProcExit
            Start-Sleep -Milliseconds 300
            Assert-Eq '4c: 退出后五键逐值回到起跑前' $before.Canon (Get-StateCanon (Read-ProxyState))
            Note-Timeline ('S4c 正常路径：PAC=' + $pac.Url + ' exit=' + [string]$q.ProcExit)
        }

        # ------------------------------------------------------------ STEP 5 失败路径
        Invoke-Step '5' '失败路径：端口占用 / PAC 端口占用 / 上游死端口 / GUI 启动回滚' {
            $before = $script:curBefore

            # ---- 5a 代理端口被占：显式失败、不写 PAC
            $occ = New-OccupiedPort
            try {
                $dirA = Join-Path $script:stepDir 'failA'
                $cfgA = Join-Path $dirA 'cfg'
                $dataA = Join-Path $dirA 'data'
                $null = New-SandboxConfig $cfgA $null
                $instA = Start-ZenHidden 's5a' $dirA $dataA $cfgA @('--port', [string]$occ.Port)
                $exited = $instA.Proc.WaitForExit($StartTimeoutSec * 1000)
                Assert-True '5a: 端口被占时进程在超时内退出（未挂起）' $exited ('pid=' + $instA.Proc.Id)
                $procExit = $null
                if ($exited) { $procExit = $instA.Proc.ExitCode }
                Assert-Eq '5a: 启动失败退出码 = 1' 1 $procExit
                $errText = Get-Content -LiteralPath $instA.Err -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
                Note ('[STEP 5a] stderr=' + $errText)
                Assert-True '5a: stderr 明示「启动代理失败」' ([string]$errText -match '启动代理失败') ''
                $logA = Read-LogText $instA
                Assert-True '5a: 日志不含「已设置系统代理（PAC 模式）」' (-not $logA.Contains('已设置系统代理（PAC 模式）')) ''
                Assert-Eq '5a: 注册表未被写 PAC（五键=起跑前）' $before.Canon (Get-StateCanon (Read-ProxyState))
                Assert-True '5a: 未留下 sysproxy 快照' (-not (Test-Path -LiteralPath (Join-Path $dataA 'sysproxy-backup.json'))) ''
                Note-Timeline ('S5a 代理端口占用：exit=' + [string]$procExit + ' PAC=' + (Get-PacValue))
            }
            finally { $occ.Listener.Stop() }

            # ---- 5b PAC 端口被占（R1 修复后与 4b 同语义；保留原编号做重复验证，防单次偶然）
            $occ2 = New-OccupiedPort
            try {
                $dirB = Join-Path $script:stepDir 'failB'
                $cfgB = Join-Path $dirB 'cfg'
                $dataB = Join-Path $dirB 'data'
                $pacPort = $occ2.Port
                $null = New-SandboxConfig $cfgB { param($cfg) $cfg.proxy.pacPort = $pacPort }
                $instB = Start-ZenHidden 's5b' $dirB $dataB $cfgB
                $pacWarn = Wait-FilePattern $instB.Err '设置系统代理失败' $StartTimeoutSec
                Assert-True '5b: 显式报错「设置系统代理失败」' ($null -ne $pacWarn) ('stderr=' + (Get-Content -LiteralPath $instB.Err -Raw -Encoding UTF8 -ErrorAction SilentlyContinue))
                $exited = $instB.Proc.WaitForExit($StartTimeoutSec * 1000)
                Assert-True '5b: 设 PAC 失败后进程在超时内退出' $exited ('pid=' + $instB.Proc.Id)
                $procExit = $null
                if ($exited) { $procExit = $instB.Proc.ExitCode }
                Assert-Eq '5b: 退出码 = 1' 1 $procExit
                $logB = Read-LogText $instB
                Assert-True '5b: 日志从未记录 set AutoConfigURL（PAC 未写入）' (-not $logB.Contains('set AutoConfigURL')) ''
                Assert-True '5b: 日志不含「已设置系统代理（PAC 模式）」' (-not $logB.Contains('已设置系统代理（PAC 模式）')) ''
                Assert-Eq '5b: 注册表未被写 PAC（五键=起跑前）' $before.Canon (Get-StateCanon (Read-ProxyState))
                Assert-True '5b: 未留下 sysproxy 快照' (-not (Test-Path -LiteralPath (Join-Path $dataB 'sysproxy-backup.json'))) ''
                Assert-True '5b: PAC 端口仍被脚本占用（产品没抢到，也没写死 PAC）' ((Get-ListenerOwner $pacPort) -ne $instB.Proc.Id) ''
                Note-Timeline ('S5b PAC 端口占用：exit=' + [string]$procExit + ' PAC=' + (Get-PacValue) + '（应=起跑前）')
            }
            finally { $occ2.Listener.Stop() }

            # ---- 5c 上游配死端口：启动不因此失败（与 Go 一致），PAC 指向本机活代理而非死上游
            $dirC = Join-Path $script:stepDir 'failC'
            $cfgC = Join-Path $dirC 'cfg'
            $dataC = Join-Path $dirC 'data'
            $null = New-SandboxConfig $cfgC {
                param($cfg)
                # default-config.json 没有 proxy.upstream 键（ConvertFrom-Json 得到 $null），
                # PSCustomObject 也不允许直接赋值新属性，必须 Add-Member（整对象新建）。
                $cfg.proxy | Add-Member -NotePropertyName upstream -Force -NotePropertyValue ([pscustomobject]@{
                        enabled  = $true
                        type     = 'http'
                        host     = '127.0.0.1'
                        port     = 1
                        username = ''
                        password = ''
                    })
            }
            $instC = Start-ZenHidden 's5c' $dirC $dataC $cfgC
            $pacC = Wait-PacLine $instC $StartTimeoutSec
            Assert-True '5c: 上游死端口不阻断启动（与 Go 一致：配置只告警、不阻断）' ($null -ne $pacC) ''
            if ($null -ne $pacC) {
                $logC = Read-LogText $instC
                Assert-True '5c: 日志含上游生效值（http://127.0.0.1:1）' ($logC.Contains('上游代理：生效值=http://127.0.0.1:1')) ''
                Assert-True '5c: PAC 指向本机代理端口（活）而非死上游' ($pacC.ProxyPort -ne 1 -and $pacC.ProxyPort -gt 0) ('proxyPort=' + $pacC.ProxyPort)
                Assert-Eq '5c: 代理端口确有监听（本实例）' $instC.Proc.Id (Get-ListenerOwner $pacC.ProxyPort)
                $bodyC = Get-PacBody $pacC.Url
                Assert-True '5c: PAC 内容不指向死上游端口 1' (-not $bodyC.Contains('PROXY 127.0.0.1:1"')) ''
                Assert-Eq '5c: 接管中 AutoConfigURL=本实例 PAC' $pacC.Url (Get-PacValue)
                Note-Timeline ('S5c 上游死端口：PAC=' + $pacC.Url + ' proxyPort=' + $pacC.ProxyPort)
                $qC = Quit-ZenInstance $instC
                Assert-Eq '5c: --quit 退出码' 0 $qC.QuitExit
                Assert-True '5c: 进程已退出' $qC.Exited ''
                Start-Sleep -Milliseconds 300
                Assert-Eq '5c: 退出后五键逐值回到起跑前' $before.Canon (Get-StateCanon (Read-ProxyState))
            }

            # ---- 5d GUI 启动路径：PAC 端口被占 → app.rs:876-897 回滚停止并报错
            if (-not $SkipGui) {
                $occ3 = New-OccupiedPort
                try {
                    $dirD = Join-Path $script:stepDir 'failD'
                    $cfgD = Join-Path $dirD 'cfg'
                    $dataD = Join-Path $dirD 'data'
                    $pacPortD = $occ3.Port
                    $null = New-SandboxConfig $cfgD { param($cfg) $cfg.proxy.pacPort = $pacPortD }
                    $instD = Start-ZenGui 's5d' $dirD $dataD $cfgD
                    $rollback = Wait-LogNew $instD '' '启动后设置系统代理失败：[^\r\n]*' $GuiTimeoutSec
                    Assert-True '5d: GUI 启动失败分支日志「启动后设置系统代理失败」' ($null -ne $rollback) ('log=' + $instD.Log)
                    Assert-True '5d: 日志含「按 Go 语义回滚停止代理」' ((Read-LogText $instD).Contains('按 Go 语义回滚停止代理')) ''
                    Start-Sleep -Milliseconds 800
                    $logD = Read-LogText $instD
                    $mProxy = [regex]::Match($logD, '代理启动完成：监听 127\.0\.0\.1:(\d+)')
                    Assert-True '5d: 日志有代理启动完成行（回滚前确实起来过）' $mProxy.Success ''
                    Assert-True '5d: 日志不含「已设置系统代理（PAC 模式）」' (-not $logD.Contains('已设置系统代理（PAC 模式）')) ''
                    Assert-Eq '5d: 注册表未被写 PAC（五键=起跑前）' $before.Canon (Get-StateCanon (Read-ProxyState))
                    if ($mProxy.Success) {
                        $proxyPortD = [int]$mProxy.Groups[1].Value
                        Assert-True '5d: 回滚后代理端口不再监听（已停止代理）' (Wait-PortFree $proxyPortD 8) ('port=' + $proxyPortD)
                    }
                    Assert-True '5d: GUI 进程仍存活（只回滚代理，不崩进程）' (-not $instD.Proc.HasExited) ''
                    $qD = Quit-ZenInstance $instD
                    Assert-Eq '5d: --quit 退出码' 0 $qD.QuitExit
                    Assert-True '5d: GUI 已退出' $qD.Exited ''
                    Start-Sleep -Milliseconds 300
                    Assert-Eq '5d: 退出后五键逐值回到起跑前' $before.Canon (Get-StateCanon (Read-ProxyState))
                    Note-Timeline ('S5d GUI 启动回滚：' + [string]$rollback + ' PAC=' + (Get-PacValue))
                }
                finally { $occ3.Listener.Stop() }
            }
            else { Note '[STEP 5d] SKIP（-SkipGui）' }
        }
    }
}
finally {
    Stop-AllOurInstances 'GLOBAL finally'
    Restore-ProxyState $globalBefore.State
    Restore-Baseline $globalBefore.Baseline
    $finalState = Read-ProxyState
    $finalSame = ((Get-StateCanon $finalState) -ceq $globalBefore.Canon)
    $finalBase = Read-Baseline
    $finalBaseSame = (($null -eq $finalBase -and $null -eq $globalBefore.Baseline) -or ($finalBase -ceq $globalBefore.Baseline))
    Note ('[GLOBAL] 最终回读=' + (Get-StateCanon $finalState))
    Note ('[GLOBAL] 与起跑快照逐值一致=' + $finalSame + ' 基准一致=' + $finalBaseSame)
    if (-not $finalSame) { Add-Failure '[GLOBAL] 收尾回读与起跑快照不一致' }
    if (-not $finalBaseSame) { Add-Failure '[GLOBAL] 收尾全局基准与起跑不一致' }
    # Run 键终检（用户资产：只报不改）
    $runAfterExport = Join-Path $script:runDir 'runkey_global_after.reg'
    try { $null = Export-RunKey $runAfterExport }
    catch { Note ('[GLOBAL] Run 键收尾导出失败：' + $_.Exception.Message); $runAfterExport = '' }
    Assert-RunKeyUnchanged 'GLOBAL' $script:runKeyCanon $script:runKeyBeforeExport $runAfterExport
    # 证书终检：全程不得改变根库 Zen 证书集合
    $certsFinal = @(Get-ZenCerts)
    $thumbsFinal = @($certsFinal | ForEach-Object { $_.Thumbprint })
    $sameSet = (($thumbsFinal -join ',') -ceq ($script:certBaseline -join ','))
    Note ('[GLOBAL] 根库 Zen 证书终检：count=' + $certsFinal.Count + ' 与起跑相同=' + $sameSet + ' thumbs=' + ($thumbsFinal -join ','))
    if (-not $sameSet) { Add-Failure ('[GLOBAL] 根库 Zen 证书集合与起跑不同：before=' + ($script:certBaseline -join ',') + ' after=' + ($thumbsFinal -join ',')) }
    # 残留进程终检（只报，不按名杀）
    $left = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Exe })
    Note ('[GLOBAL] 残留 zen-plus-rs 进程数=' + $left.Count + $(if ($left.Count -gt 0) { ' PID=' + (($left | ForEach-Object { $_.Id }) -join ',') } else { '' }))
    if ($left.Count -gt 0) { Add-Failure '[GLOBAL] 残留进程（脚本未能收干净，请按 PID 人工核对）' }
    # 汇总
    $passed = ($script:failures.Count -eq 0)
    $summary = [ordered]@{
        generated_at = (Get-Date -Format 'o')
        exe          = $Exe
        exe_sha256   = $(if (Test-Path -LiteralPath $Exe) { (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash } else { '<missing>' })
        run_dir      = $script:runDir
        verdict      = $(if ($passed) { 'PASS' } else { 'FAIL' })
        failures     = $script:failures.ToArray()
        warnings     = $script:warnings.ToArray()
        steps        = $script:stepResults.ToArray()
        timeline     = $script:timeline.ToArray()
    }
    $summaryPath = Join-Path $script:runDir 'summary.json'
    $summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $summaryPath -Encoding UTF8
    Note ('[SUMMARY] ' + $summaryPath)
    Note ('[RESULT] steps=' + $script:stepResults.Count + ' failures=' + $script:failures.Count)
    foreach ($f in $script:failures) { Note ('[RESULT][FAIL] ' + $f) }
    foreach ($w in $script:warnings) { Note ('[RESULT][WARN] ' + $w) }
    if ($passed) { $exitCode = 0 } else { $exitCode = 1 }
    Write-Output ('SYSPROXY_REGRESS=' + $(if ($passed) { 'PASS' } else { 'FAIL' }))
}

exit $exitCode
