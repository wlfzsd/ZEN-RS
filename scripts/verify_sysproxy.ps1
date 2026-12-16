# theme=rust-port status=active date=2026-12-10
<#
.SYNOPSIS
  验证「系统代理快照/还原」在真实注册表上的行为（N-04/N-05 修复的运行时证据）。

.DESCRIPTION
  为什么必须单独验：这两个缺陷的判据不是「代码看起来对了」，而是
  「用户原来的 ProxyServer / ProxyEnable / PAC 能否一字不差地回来」。
  测试本体是 `crates/zen-net/src/sysproxy.rs` 里的 `#[ignore]` 单测
  `snapshot_restore_round_trip_real_registry`，本脚本负责：

    1. 把 5 个相关值（ProxyEnable/ProxyServer/ProxyOverride/AutoConfigURL/AutoDetect）
       的类型+数据记进 `before_internet-settings.json`，并用 `reg export` 整键兜底；
    2. 构造「用户自己配了公司代理」的现场（corp-proxy:8080 + ProxyEnable=1）；
    3. 在 try 块里跑那条 ignored 单测（它会接管 → 断言 → 还原 → 断言）；
    4. **finally 必执行**：按 before 快照逐值还原（原来有就按原类型写回，原来没有才删），
       然后回读注册表与 before 快照逐值比对；不一致判 FAIL；
    5. 输出 `SYSPROXY=PASS` / `SYSPROXY=FAIL <原因>`，退出码 0/1。

  测试卫生（2026-12-10 用户实测投诉后加）：本脚本会真实改写 HKCU Internet Settings，
  因此还原不是「尽力而为」而是硬断言——finally 里回读不一致一律判失败。脚本若被强杀，
  `before_internet-settings.json` 与 `internet-settings-backup.reg` 用来手工还原。

  产物：<OutDir>\ 下 before/after JSON、.reg 备份、测试日志、report.txt。

  用法：
    pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\verify_sysproxy.ps1
#>

$ErrorActionPreference = 'Stop'
$proj = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path 'E:\zen-smoke' ('sysproxy-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force $outDir | Out-Null
$backupReg = Join-Path $outDir 'internet-settings-backup.reg'
$beforeJson = Join-Path $outDir 'before_internet-settings.json'
$afterJson = Join-Path $outDir 'after_internet-settings.json'
$logPath = Join-Path $outDir 'cargo-test.log'
$subKey = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$valueNames = @('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL', 'AutoDetect')
$failures = New-Object System.Collections.Generic.List[string]

function Note([string]$msg) {
    Write-Host $msg
    Add-Content -LiteralPath (Join-Path $outDir 'report.txt') -Value $msg -Encoding UTF8
}

# 读 5 个值的「类型 + 原始数据」；值不存在则不出现在快照里（还原时据此删除）。
function Read-SettingsSnapshot {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($subKey)
    if ($null -eq $key) { return @{} }
    try {
        $existing = @($key.GetValueNames())
        $snapshot = @{}
        foreach ($name in $valueNames) {
            if ($existing -contains $name) {
                $snapshot[$name] = @{
                    kind  = [int]$key.GetValueKind($name)
                    value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                }
            }
        }
        return $snapshot
    }
    finally { $key.Close() }
}

# 按快照逐值还原：原来有 → 按原类型/原数据写回；原来没有 → 删除测试新增的值。
function Restore-SettingsSnapshot([hashtable]$snapshot) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($subKey, $true)
    if ($null -eq $key) { throw "无法以写权限打开 HKCU\$subKey" }
    try {
        $existing = @($key.GetValueNames())
        foreach ($name in $valueNames) {
            if ($snapshot.ContainsKey($name)) {
                $kind = [Microsoft.Win32.RegistryValueKind]$snapshot[$name].kind
                $key.SetValue($name, $snapshot[$name].value, $kind)
            }
            elseif ($existing -contains $name) {
                $key.DeleteValue($name, $false)
            }
        }
    }
    finally { $key.Close() }
}

# 规范化成可比较的 JSON（键按固定顺序；DWORD/字符串统一转字符串便于比对）。
function ConvertTo-CanonicalJson([hashtable]$snapshot) {
    $obj = [ordered]@{}
    foreach ($name in $valueNames) {
        if ($snapshot.ContainsKey($name)) {
            $obj[$name] = [ordered]@{
                kind  = [int]$snapshot[$name].kind
                value = [string]$snapshot[$name].value
            }
        }
    }
    return ($obj | ConvertTo-Json -Compress -Depth 4)
}

# ---- 1. 记录改前快照（JSON + 整键 reg 兜底） ----
$before = Read-SettingsSnapshot
$beforeText = ConvertTo-CanonicalJson $before
Set-Content -LiteralPath $beforeJson -Value $beforeText -Encoding UTF8
Note "[1] 改前快照（5 值）：$beforeText"
& reg.exe export ('HKCU\' + $subKey) $backupReg /y | Out-Null
if ($LASTEXITCODE -ne 0) {
    Note "SYSPROXY=FAIL 无法导出注册表键（reg export exit=$LASTEXITCODE）"
    exit 1
}
Note "[1] 已导出注册表整键兜底：$backupReg"

$testExit = -1
$ran = $false
$ok = $false
try {
    # ---- 2. 造用户现场 ----
    & reg.exe add ('HKCU\' + $subKey) /v ProxyServer /t REG_SZ /d 'corp-proxy:8080' /f | Out-Null
    & reg.exe add ('HKCU\' + $subKey) /v ProxyEnable /t REG_DWORD /d 1 /f | Out-Null
    & reg.exe delete ('HKCU\' + $subKey) /v AutoConfigURL /f 2>$null | Out-Null
    Note ("[2] 构造用户代理现场：ProxyServer=corp-proxy:8080 ProxyEnable=1 AutoConfigURL=(deleted)")

    # ---- 3. 只跑那一条 ignored 单测（不跑其它 ignored 用例，避免多余系统副作用） ----
    if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = 'E:\zen-dev-target' }
    $build = Join-Path $proj 'build.ps1'
    & pwsh -NoProfile -ExecutionPolicy Bypass -File $build test -p zen-net --lib -- --ignored snapshot_restore_round_trip_real_registry *> $logPath
    $testExit = $LASTEXITCODE
    $log = Get-Content -LiteralPath $logPath -Encoding UTF8
    $ran = ($log | Select-String -Pattern 'snapshot_restore_round_trip_real_registry').Count -gt 0
    $ok = ($log | Select-String -Pattern 'snapshot_restore_round_trip_real_registry.*\.\.\.\s*ok').Count -gt 0
    Note "[3] cargo test exit=$testExit 命中测试名=$ran 通过=$ok（CARGO_TARGET_DIR=$($env:CARGO_TARGET_DIR)）"
    if (-not $ran) { $failures.Add('ignored 单测没有被执行（--ignored 过滤没命中）') }
    if (-not $ok) { $failures.Add("ignored 单测未通过（exit=$testExit，见 $logPath）") }
}
catch {
    $failures.Add("脚本异常：$($_.Exception.Message)")
}
finally {
    # ---- 4. 无条件还原 + 回读断言（即使上面抛异常也必须执行） ----
    Restore-SettingsSnapshot $before
    $after = Read-SettingsSnapshot
    $afterText = ConvertTo-CanonicalJson $after
    Set-Content -LiteralPath $afterJson -Value $afterText -Encoding UTF8
    if ($afterText -ne $beforeText) {
        $failures.Add("还原后回读与改前快照不一致：before=$beforeText after=$afterText")
    }
    Note "[4] 已按改前快照逐值还原并回读：$afterText"
}

if ($failures.Count -gt 0) {
    Note ("SYSPROXY=FAIL " + ($failures -join ' | '))
    exit 1
}
Note "SYSPROXY=PASS 接管后还原的用户设置与接管前一致；快照文件已删除；改前/改后注册表逐值一致"
exit 0
