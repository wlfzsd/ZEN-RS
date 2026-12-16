# theme=验收 status=active date=2026-12-10
# 用途：一次性跑完全部验收项，输出 ACCEPT=PASS|FAIL 与逐项表（正式 exe 替换前后都用它）。
# 调用：
#   pwsh -NoProfile -File scripts\acceptance_all.ps1                       # 默认全跑（不含 30 分钟长稳）
#   pwsh -NoProfile -File scripts\acceptance_all.ps1 -Skip theme,perf      # 跳过指定项
#   pwsh -NoProfile -File scripts\acceptance_all.ps1 -WithSoak             # 追加长稳（默认 30 分钟）
#   pwsh -NoProfile -File scripts\acceptance_all.ps1 -Exe <路径>           # 指定被测二进制
# 输入：release exe（存在且无运行中实例）；构建用 CARGO_TARGET_DIR=E:\zen-dev-target
# 输出：控制台逐项表 + logs\acceptance_<时间戳>\<项>.log；末行 ACCEPT=PASS|FAIL passed=N failed=M
# 退出码：0=全过；1=有失败；2=环境不满足（二进制缺失）；3=环境脏（同名进程在跑，SKIPPED 不判红）
# 步骤：check → test → instance → tray → theme → uilocks（记录态，非计分）→ tabfunc → smoke → perf
#       uilocks 调用 scripts\ui_layout_locks.ps1（只读 PNG）；界面修复未开始时基线预期 FAIL（3/3），
#       因此它只记录、不判红、不计入 passed/failed；修复后同一命令必须变成 UI_LOCKS=PASS passed=3。
# 沙箱：每项调用前自动注入 ZEN_PLUS_CONFIG_DIR / ZEN_PLUS_DATA_DIR = E:\zen-smoke\accept_<时间戳>\{cfg,data}；
#       perf 后断言被测进程日志路径落在该沙箱内（输出 PERF_SANDBOX=PASS|FAIL）。
#
# 2026-12-11 验收轮修改（只动脚本，不动业务代码）：
#   ① 单实例预检从"任何 zen-plus-rs.exe 都拦"改为"只拦持 GUI 单实例锁的实例"：
#      依据 crates/zen-gui/src/main.rs:545-552 gui_needs_single_instance（--headless/--hidden/--quit 不占锁）；
#      实测环境常驻 E:\zen-accept\yt\bin\zen-plus-rs.exe --headless --port 17832，headless 不阻塞界面用例。
#   ② 新增系统状态红线保护：HKCU\...\Run\Zen（tabfunc 会点开机自启开关）运行前快照、
#      运行后回读断言，不一致则按基线回写并判失败（AUTOSTART_RESTORE=PASS|FAIL）；
#      tab_funcs.ps1:1207-1220 自己在 finally 恢复但缺回读断言，故由本脚本补上。
#   ③ 新增系统代理 5 值（ProxyEnable/ProxyServer/ProxyOverride/AutoConfigURL/AutoDetect）
#      运行前快照、结束回读断言（SYSSTATE_PROXY=PASS|FAIL）——Go 原版 Zen 正用 PAC 服务用户上网，改动即红线。
#   ④ 新增 Zen 相关根证书数量快照/回读断言（SYSSTATE_CERT=PASS|FAIL），只断言不删证书。

param(
    [string]$Exe = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\zen-plus-rs.exe'),
    [string[]]$Skip = @(),
    # test-workspace 看门狗（2026-12-12 lead 要求）：超过该秒数未完成即判 TEST=TIMEOUT 并杀进程树。
    # 依据：2026-12-12 02:40–03:02 冷编译 E:\zen-dev-target 下该项实测 1333.1 s（其它代理并发构建），
    #       20 min 阈值对"冷编译"会误杀；本机热 target 下 12-10/12-12 两轮为 665 s / 409 s。
    # 移除：改为先在 warm target 上跑或把 test 拆成编译/执行两步计时之后。
    [int]$TestWatchdogSeconds = 1200,
    [switch]$WithSoak,
    [int]$SoakMinutes = 30,
    # uilocks 截图目录覆盖（默认用本轮 theme 步产出的目录；该目录缺 runtime-home 时脚本自身报 SKIP）。
    [string]$UiLocksShotsDir = ''
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$build = Join-Path $repo 'build.ps1'
$scripts = $PSScriptRoot
$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$outDir = Join-Path $repo ('logs\acceptance_' + $stamp)
New-Item -ItemType Directory -Force $outDir | Out-Null
$env:CARGO_TARGET_DIR = 'E:\zen-dev-target'

# 沙箱注入（2026-12-10 修）：instance/tray/theme/tabfunc/smoke 收尾会把 ZEN_PLUS_* 清空，
# 同进程顺序调用下一个子脚本时沙箱就丢了（perf 曾回落到真实 %LocalAppData%\Zen，追加 2.5MB 日志）。
# 故改为每个子项调用前显式注入，不依赖父进程残留；perf 后再断言日志路径。
$sandboxRoot = Join-Path 'E:\zen-smoke' ('accept_' + $stamp)
$sandboxCfg = Join-Path $sandboxRoot 'cfg'
$sandboxData = Join-Path $sandboxRoot 'data'
New-Item -ItemType Directory -Force -Path $sandboxCfg, $sandboxData | Out-Null
function Set-SandboxEnv {
    $env:ZEN_PLUS_CONFIG_DIR = $sandboxCfg
    $env:ZEN_PLUS_DATA_DIR = $sandboxData
}

function Say([string]$m) { Write-Output $m }

if (-not (Test-Path $Exe)) { Say ("ACCEPT=ENV_MISSING 二进制不存在：" + $Exe); exit 2 }

# 开局环境闸（2026-12-12 lead 裁定，事故 m01069）：任何同名 zen-plus-rs.exe 进程都视为脏环境。
# 为什么不再"忽略非 GUI 实例"：单实例锁与端口占用会跨用例干扰——实测并发线的 headless 实例
# （17980）抢走锁，theme/dark 与 tabfunc 双双假红，把"环境冲突"误报成"产品回归"。
# 判据：脏 → 只输出 ENV_DIRTY 与 ACCEPT=SKIPPED（退出码 3），一项都不跑。
# 2026-12-13 加固（lead 授权，唯一改动；产品判据零放宽）：原闸门只查"开跑瞬间"，本轮实测开跑后
#   并发代理才拉起 GUI（--start --port 18515）⇒ 单实例锁被抢，instance/tray/theme/tabfunc 连环假红。
#   改为：等到同名进程连续 10 s 为 0 才开跑；120 s 内等不到 ⇒ BLOCKED reason=instance_lock_busy，
#   输出 ACCEPT=SKIPPED 并 exit 3，一项都不跑（不跑半轮）。开跑时仍要求进程数为 0（下面原闸门保留）。
$quietHoldSeconds = 10
$quietWaitBudgetSeconds = 120
$quietDeadline = (Get-Date).AddSeconds($quietWaitBudgetSeconds)
$quietSince = $null
$foreign = @()
while ((Get-Date) -lt $quietDeadline) {
    $foreign = @(Get-CimInstance Win32_Process -Filter "Name='zen-plus-rs.exe'" -ErrorAction SilentlyContinue)
    if ($foreign.Count -eq 0) {
        if ($null -eq $quietSince) { $quietSince = Get-Date }
        if (((Get-Date) - $quietSince).TotalSeconds -ge $quietHoldSeconds) { break }
    } else {
        $quietSince = $null
    }
    Start-Sleep -Seconds 1
}
$quietOk = ($null -ne $quietSince) -and (((Get-Date) - $quietSince).TotalSeconds -ge $quietHoldSeconds)
if (-not $quietOk) {
    Say ('BLOCKED reason=instance_lock_busy waited_s=' + $quietWaitBudgetSeconds + ' hold_s=' + $quietHoldSeconds + ' procs=' + $foreign.Count)
    foreach ($fp in $foreign) {
        $fports = @(Get-NetTCPConnection -State Listen -OwningProcess $fp.ProcessId -ErrorAction SilentlyContinue |
            ForEach-Object { $_.LocalPort })
        $fportText = if ($fports.Count -gt 0) { ($fports -join ',') } else { '(none)' }
        Say ('  pid=' + $fp.ProcessId + ' ports=' + $fportText + ' path=' + $fp.ExecutablePath + ' cmd=' + $fp.CommandLine)
    }
    Say 'ACCEPT=SKIPPED reason=instance_lock_busy（120s 内未出现连续 10s 静默窗；等清场后重跑，不跑半轮）'
    exit 3
}
Say ('ENV_QUIET hold_s=' + $quietHoldSeconds + ' waited_s=' + $quietWaitBudgetSeconds + ' procs=0')
$foreign = @(Get-CimInstance Win32_Process -Filter "Name='zen-plus-rs.exe'" -ErrorAction SilentlyContinue)
if ($foreign.Count -gt 0) {
    Say ('ENV_DIRTY procs=' + $foreign.Count + '（开跑前同名 zen-plus-rs.exe 必须为空）')
    foreach ($fp in $foreign) {
        $fports = @(Get-NetTCPConnection -State Listen -OwningProcess $fp.ProcessId -ErrorAction SilentlyContinue |
            ForEach-Object { $_.LocalPort })
        $fportText = if ($fports.Count -gt 0) { ($fports -join ',') } else { '(none)' }
        Say ('  pid=' + $fp.ProcessId + ' ports=' + $fportText + ' path=' + $fp.ExecutablePath + ' cmd=' + $fp.CommandLine)
    }
    Say 'ACCEPT=SKIPPED reason=env_dirty（环境不干净，结论不可信；等清场后重跑）'
    exit 3
}

$results = New-Object System.Collections.ArrayList
function Run-Step([string]$name, [string]$marker, [scriptblock]$action) {
    if ($Skip -contains $name) { [void]$results.Add([pscustomobject]@{ item = $name; ok = $true; text = 'SKIPPED'; sec = 0 }); Say ("[skip] " + $name); return }
    $log = Join-Path $outDir ($name + '.log')
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $code = 0
    try {
        # 先落空文件：某些脚本只用 Write-Host 输出（不进 stdout 流），$raw 可能为空，
        # 此时 Set-Content 会因无输入而不建文件，后面的 Select-String 就会报"路径不存在"。
        Set-Content -Path $log -Value '' -Encoding UTF8
        Set-SandboxEnv
        $raw = & $action *>&1
        if ($null -ne $raw) {
            $raw | ForEach-Object { $_.ToString() } | Add-Content -Path $log -Encoding UTF8
        }
        if ($null -ne $LASTEXITCODE) { $code = $LASTEXITCODE }
    } catch {
        ($_ | Out-String) | Add-Content -Path $log -Encoding UTF8
        $code = 1
    }
    $sw.Stop()
    $hit = Select-String -Path $log -Pattern $marker -SimpleMatch -ErrorAction SilentlyContinue | Select-Object -First 1
    # 2026-12-12 lead 裁定：判定以标记行为准，退出码只作诊断（实测 perf 项打印 PERF_IDLE=PASS 但
    # $LASTEXITCODE 被后面的 PERF_RULECOUNT 断言残留成 1，导致 ok=False 与 text 自相矛盾）。
    # 失败信号：日志出现 =FAIL / test result: FAILED / error: test failed / TEST=TIMEOUT
    # （否则"标记出现但同时有 FAIL 行"会被误判为过）。
    $failHit = Select-String -Path $log -Pattern '=FAIL\b', 'test result: FAILED', 'error: test failed', 'TEST=TIMEOUT' -ErrorAction SilentlyContinue | Select-Object -First 1
    $ok = ($null -ne $hit) -and ($null -eq $failHit)
    $text = if ($failHit) { $failHit.Line.Trim() } elseif ($hit) { $hit.Line.Trim() } else { 'marker-not-found' }
    if ($code -ne 0) { Add-Content -Path $log -Encoding UTF8 -Value ('STEP_EXITCODE=' + $code + '（仅诊断，判定以标记行为准）') }
    [void]$results.Add([pscustomobject]@{ item = $name; ok = $ok; text = $text; sec = [math]::Round($sw.Elapsed.TotalSeconds, 1) })
    Say (("[" + $(if ($ok) { 'pass' } else { 'FAIL' }) + "] ") + $name + '  ' + $text + '  ' + $sw.Elapsed.TotalSeconds + 's')
}

# ---- 系统状态红线快照/回读（2026-12-11 增；谁改谁还原，回读不一致即判失败）----
# tab_funcs.ps1 会点「登录时自动启动 Zen」开关（scripts/tab_funcs.ps1:5、:1161-1180），
# 其 finally（scripts/tab_funcs.ps1:1207-1220）按基线恢复但没做回读断言，故本脚本补：
# 运行前快照、运行后回读逐值断言，不一致则按基线回写并置失败。
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$runValue = 'Zen'
function Get-RunZenSnapshot {
    $item = Get-ItemProperty -Path $runKey -Name $runValue -ErrorAction SilentlyContinue
    if ($null -eq $item) { return [pscustomobject]@{ present = $false; value = $null } }
    return [pscustomobject]@{ present = $true; value = [string]$item.$runValue }
}
function Restore-RunZenSnapshot([pscustomobject]$snap) {
    if ($snap.present) { Set-ItemProperty -Path $runKey -Name $runValue -Value $snap.value -ErrorAction SilentlyContinue }
    else { Remove-ItemProperty -Path $runKey -Name $runValue -ErrorAction SilentlyContinue }
}
function Assert-RunZenRestored([pscustomobject]$snap) {
    $now = Get-RunZenSnapshot
    $same = ($now.present -eq $snap.present) -and ([string]$now.value -eq [string]$snap.value)
    if (-not $same) {
        Restore-RunZenSnapshot $snap
        $after = Get-RunZenSnapshot
        $ok2 = ($after.present -eq $snap.present) -and ([string]$after.value -eq [string]$snap.value)
        Write-Host ('AUTOSTART_RESTORE=FAIL 回读不一致 expected_present=' + $snap.present + ' expected_value=' + $snap.value + ' actual_present=' + $now.present + ' actual_value=' + $now.value + '；已按基线回写，二次回读=' + $(if ($ok2) { 'PASS' } else { 'FAIL' }))
        $global:LASTEXITCODE = 1
        return $false
    }
    Write-Host ('AUTOSTART_RESTORE=PASS present=' + $snap.present + ' value=' + $snap.value)
    return $true
}

# 系统代理 5 值：Go 原版 Zen 正在用 PAC（AutoConfigURL→127.0.0.1:4513）服务用户上网，
# 任何验收项都不许改；快照→结束回读，不一致按基线回写并判失败。
$proxyKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$proxyNames = @('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL', 'AutoDetect')
function Get-SysProxySnapshot {
    $item = Get-ItemProperty -Path $proxyKey -ErrorAction SilentlyContinue
    $snap = [ordered]@{}
    foreach ($n in $proxyNames) {
        if ($null -eq $item) { $snap[$n] = $null } else { $snap[$n] = $item.$n }
    }
    return [pscustomobject]$snap
}
function Assert-SysProxyUnchanged([pscustomobject]$before) {
    $after = Get-SysProxySnapshot
    $diff = @()
    foreach ($n in $proxyNames) {
        if ([string]$before.$n -ne [string]$after.$n) {
            $diff += ($n + ': before=[' + $before.$n + '] after=[' + $after.$n + ']')
        }
    }
    if ($diff.Count -eq 0) {
        Write-Host ('SYSSTATE_PROXY=PASS ' + (($proxyNames | ForEach-Object { $_ + '=' + $before.$_ }) -join ' '))
        return $true
    }
    Write-Host ('SYSSTATE_PROXY=FAIL 系统代理被改：' + ($diff -join '; '))
    # 按基线回写（只写回本脚本快照里的 5 个值），并回读断言恢复结果
    @('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL', 'AutoDetect') | ForEach-Object {
        $n = $_
        if ($null -eq $before.$n) {
            Remove-ItemProperty -Path $proxyKey -Name $n -ErrorAction SilentlyContinue
        } else {
            Set-ItemProperty -Path $proxyKey -Name $n -Value $before.$n -ErrorAction SilentlyContinue
        }
    }
    $restored = Get-SysProxySnapshot
    $diff2 = @()
    foreach ($n in $proxyNames) { if ([string]$before.$n -ne [string]$restored.$n) { $diff2 += $n } }
    Write-Host ('SYSSTATE_PROXY_RESTORE=' + $(if ($diff2.Count -eq 0) { 'PASS' } else { 'FAIL fields=' + ($diff2 -join ',') }))
    return $false
}

# Zen 相关根证书：只快照/回读断言（不删用户证书）；本套验收没有安装证书的用例
# （tab_funcs 配置显式 caInstalled=false，见 scripts/tab_funcs.ps1:46）。
function Get-ZenRootCerts {
    $hits = @()
    foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
        $hits += @(Get-ChildItem -Path $store -ErrorAction SilentlyContinue |
            Where-Object { $_.Subject -match 'Zen' } | ForEach-Object { $store + '|' + $_.Thumbprint })
    }
    return @($hits | Sort-Object)
}

$runBaseline = Get-RunZenSnapshot
$proxyBaseline = Get-SysProxySnapshot
$certBaseline = Get-ZenRootCerts
$exeShaBefore = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash
$proxyBaseline | ConvertTo-Json | Set-Content -Path (Join-Path $outDir 'sysproxy-before.json') -Encoding UTF8
Say ('SYSSTATE_BASELINE run_zen_present=' + $runBaseline.present + ' run_zen_value=' + $runBaseline.value + ' zen_root_certs=' + $certBaseline.Count + ' proxy_autoconfig=' + $proxyBaseline.AutoConfigURL)
Say ('EXE_SHA256_BEFORE=' + $exeShaBefore + ' mtime=' + (Get-Item -LiteralPath $Exe).LastWriteTime.ToString('yyyy-MM-ddTHH:mm:ss'))

# perf 沙箱断言（2026-12-10）：被测进程 stderr 会打印「日志文件：<路径>」，
# 该路径必须落在本次沙箱数据目录内；否则判失败（防沙箱注入再次被静默抹掉）。
function Assert-SandboxLogPath([string]$mode, [datetime]$since) {
    $perfDir = Join-Path $repo '测试临时\perf'
    $err = Get-ChildItem -LiteralPath $perfDir -Filter ($mode + '-*.err') -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $since.AddSeconds(-5) } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $err) { Say ('PERF_SANDBOX=FAIL 未找到 ' + $perfDir + ' 下本次运行的 ' + $mode + '-*.err'); $global:LASTEXITCODE = 1; return }
    $hit = Select-String -LiteralPath $err.FullName -Pattern '日志文件：' -SimpleMatch -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $hit) { Say ('PERF_SANDBOX=FAIL ' + $err.Name + ' 里没有「日志文件：」行'); $global:LASTEXITCODE = 1; return }
    $line = $hit.Line.Trim()
    $script:perfLogPath = (($line -split '日志文件：', 2)[1]).Trim()
    if ($line.IndexOf($sandboxData, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        Say ('PERF_SANDBOX=FAIL 日志落在沙箱外：' + $line + '（期望含 ' + $sandboxData + '）')
        $global:LASTEXITCODE = 1
        return
    }
    Say ('PERF_SANDBOX=PASS data=' + $sandboxData + ' ' + $line)
}

# 配置输入指纹：真实 filters 与沙箱 filters 的「相对路径|字节数|sha256」清单哈希。
# 用途：跨构建的"同一份输入"判据——规则条数会随去重/压缩改造变化，输入是否同一份不会。
function Get-SandboxInputManifest([string]$dataRoot) {
    $filters = Join-Path $dataRoot 'filters'
    if (-not (Test-Path -LiteralPath $filters)) { return [pscustomobject]@{ sha = ''; files = 0 } }
    $rows = Get-ChildItem -LiteralPath $filters -Recurse -File -Force -ErrorAction SilentlyContinue |
        Sort-Object FullName |
        ForEach-Object { $_.FullName.Replace($filters, '').Replace('\', '/') + '|' + $_.Length + '|' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
    $joined = ($rows -join "`n")
    $sha = [System.BitConverter]::ToString(
        [System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($joined))).Replace('-', '').ToLower()
    return [pscustomobject]@{ sha = $sha; files = @($rows).Count }
}

# 只读预置真实配置（2026-12-10 lead 裁定①）：perf 必须跑在与 20:56 相同的大配置基线上，
# 否则"空沙箱 0 条规则"会把后台列表刷新带进采样窗，<8MB 判据不可比。
# 拷贝单向（只读真实目录、只写沙箱），并对沙箱副本设只读属性，防被测进程反写回真实配置。
function Sync-SandboxRealConfig {
    $realCfg = Join-Path $env:APPDATA 'Zen'
    $realData = Join-Path $env:LOCALAPPDATA 'Zen'
    if (-not (Test-Path -LiteralPath $realCfg) -or -not (Test-Path -LiteralPath $realData)) {
        Say 'PERF_SEED=SKIP 真实配置目录不存在，按空沙箱基线运行'
        $script:perfSeeded = $false
        return
    }
    New-Item -ItemType Directory -Force -Path $sandboxCfg, $sandboxData | Out-Null
    & robocopy $realCfg $sandboxCfg /E /NFL /NDL /NJH /NJS /R:1 /W:1 | Out-Null
    if ($LASTEXITCODE -ge 8) { throw ('PERF_SEED=FAIL 拷贝真实 cfg 失败 rc=' + $LASTEXITCODE) }
    # 不复制 Logs：沙箱日志必须由被测进程新建，复制来的旧日志会让断言读到历史行
    & robocopy $realData $sandboxData /E /XD (Join-Path $realData 'Logs') /NFL /NDL /NJH /NJS /R:1 /W:1 | Out-Null
    if ($LASTEXITCODE -ge 8) { throw ('PERF_SEED=FAIL 拷贝真实 data 失败 rc=' + $LASTEXITCODE) }
    Get-ChildItem -LiteralPath $sandboxCfg, $sandboxData -Recurse -File -Force -ErrorAction SilentlyContinue |
        ForEach-Object { $_.IsReadOnly = $true }
    $seedCount = @(Get-ChildItem -LiteralPath $sandboxData -Recurse -File -Force -ErrorAction SilentlyContinue).Count
    Say ('PERF_SEED=PASS real_cfg=' + $realCfg + ' real_data=' + $realData + ' sandbox_files=' + $seedCount)
    # 硬断言：沙箱 filters 与真实 filters 必须是同一份输入（逐文件字节数+哈希），否则基线不可比
    $realMan = Get-SandboxInputManifest $realData
    $sbMan = Get-SandboxInputManifest $sandboxData
    if ($realMan.sha -ne $sbMan.sha) {
        throw ('PERF_SEED_INPUT=FAIL 沙箱 filters 与真实不一致 real_files=' + $realMan.files + ' sandbox_files=' + $sbMan.files + ' real_sha=' + $realMan.sha.Substring(0, 16) + ' sandbox_sha=' + $sbMan.sha.Substring(0, 16))
    }
    Say ('PERF_SEED_INPUT=PASS files=' + $sbMan.files + ' sha=' + $sbMan.sha.Substring(0, 16))
    $script:perfSeeded = $true
}

# 规则条数自报：读沙箱与真实日志的「规则 N 条」行。
# 判据分两种：真实日志由**本次构建**产生（mtime 晚于 exe）⇒ 必须一致；否则真实日志来自旧构建，
# 条数会因去重/压缩改造合法变化（2026-12-10 实测：旧构建 964700 → 新构建 876178），
# 此时只自报 delta 不判失败，可比性由 PERF_SEED_INPUT 的输入指纹硬断言保证。
# 注意：本函数不 throw（throw 会连 perf 的完整输出一起丢掉，2026-12-10 实测），失败只置 $global:LASTEXITCODE=1。
function Assert-SandboxRuleCount([datetime]$exeMtime) {
    if (-not $script:perfLogPath -or -not (Test-Path -LiteralPath $script:perfLogPath)) {
        Say ('PERF_RULECOUNT=FAIL 沙箱日志不存在：' + $script:perfLogPath)
        $global:LASTEXITCODE = 1
        return
    }
    # 2026-12-12 修：旧正则 '规则 (\d+) 条' 会误命中「按应用分流…生效规则 0 条」行（实测沙箱 876867 vs real 0 假红）；
    # 改成必须同一条「代理启动完成：…规则 N 条」，并只在真实日志的完整启动行确实晚于 exe 构建时才要求相等。
    $startupPattern = '代理启动完成：.+规则 (\d+) 条'
    $sbRow = Select-String -LiteralPath $script:perfLogPath -Pattern $startupPattern | Select-Object -Last 1
    if (-not $sbRow) { Say ('PERF_RULECOUNT=FAIL 沙箱日志没有完整「代理启动完成…规则 N 条」行：' + $script:perfLogPath); $global:LASTEXITCODE = 1; return }
    $sandboxRules = [int]$sbRow.Matches[0].Groups[1].Value
    $realLog = Join-Path (Join-Path $env:LOCALAPPDATA 'Zen') 'Logs\zen-plus-rs.log'
    if (-not (Test-Path -LiteralPath $realLog)) {
        Say ('PERF_RULECOUNT=WARN 真实日志不存在，跳过条数比对（输入一致性见 PERF_SEED_INPUT）：' + $realLog)
        return
    }
    $realRow = Select-String -LiteralPath $realLog -Pattern $startupPattern | Select-Object -Last 1
    if (-not $realRow) {
        Say ('PERF_RULECOUNT=WARN 真实日志没有完整「代理启动完成…规则 N 条」行（可能被中途终止的运行），跳过条数比对；沙箱 rules=' + $sandboxRules + '，输入一致性见 PERF_SEED_INPUT')
        return
    }
    $realRules = [int]$realRow.Matches[0].Groups[1].Value
    # 2026-12-12 08:24 修：真实日志的启动行即使晚于 exe 构建，也不保证与本次沙箱同一配置快照
    # （Go 原版持续更新过滤列表；实测 sandbox 877094 vs real 876867，差 227 条）。条数差异只作 WARN，
    # 输入一致性由 PERF_SEED_INPUT 的哈希硬断言；只有"沙箱自己没有完整启动行"才判 FAIL。
    $realRowTime = $null
    $tsMatch = [regex]::Match($realRow.Line, '^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})')
    if ($tsMatch.Success) {
        try { $realRowTime = [datetime]::SpecifyKind([datetime]::ParseExact($tsMatch.Groups[1].Value, 'yyyy-MM-ddTHH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture), [System.DateTimeKind]::Utc).ToLocalTime() } catch { $realRowTime = $null }
    }
    $realMtime = (Get-Item -LiteralPath $realLog).LastWriteTime
    if ($null -ne $realRowTime -and $realRowTime -gt $exeMtime -and $sandboxRules -eq $realRules) {
        Say ('PERF_RULECOUNT=PASS rules=' + $sandboxRules + '（真实日志同构建，条数一致）')
        return
    }
    Say ('PERF_RULECOUNT=WARN rules=' + $sandboxRules + ' real_last=' + $realRules + ' delta=' + ($sandboxRules - $realRules) + '（真实启动行时间 ' + $(if ($null -ne $realRowTime) { $realRowTime.ToString('yyyy-MM-ddTHH:mm:ss') } else { 'unknown' }) + ' / 日志 mtime ' + $realMtime.ToString('yyyy-MM-ddTHH:mm:ss') + '；真实日志可能来自不同配置快照，条数差异不判红，输入一致性见 PERF_SEED_INPUT）')
}

Run-Step 'check-workspace' 'Finished' { & $build check --workspace }
Run-Step 'test-workspace' 'test result:' {
    # 看门狗：Start-Process + 每 15 s 看 HasExited；超时先按父 PID 杀子进程树再杀父，判 TEST=TIMEOUT。
    # 为什么要单独包：`& build.ps1 test --workspace` 在并发构建下曾观察 22 分钟无输出，
    # Run-Step 的 $raw 要等子进程整体结束才落日志（上面 test-workspace.log 前 22 分钟只有 2 字节即此因），
    # 无法区分"还在编译"与"真挂死"；这里用轮询把两者分开并留 TEST=TIMEOUT 证据行。
    $rawLog = Join-Path $outDir ('test-workspace.' + $stamp + '.raw.log')
    $pwshExe = (Get-Process -Id $PID).Path
    $tp = Start-Process -FilePath $pwshExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $build, 'test', '--workspace') `
        -PassThru -WindowStyle Hidden -RedirectStandardOutput $rawLog -RedirectStandardError ($rawLog + '.err')
    $watchdogDeadline = (Get-Date).AddSeconds($TestWatchdogSeconds)
    $timedOut = $false
    while (-not $tp.HasExited) {
        if ((Get-Date) -gt $watchdogDeadline) {
            $timedOut = $true
            $kids = @(Get-CimInstance Win32_Process -Filter ("ParentProcessId=" + $tp.Id) -ErrorAction SilentlyContinue |
                ForEach-Object { $_.ProcessId })
            foreach ($k in $kids) { Stop-Process -Id $k -Force -ErrorAction SilentlyContinue }
            Stop-Process -Id $tp.Id -Force -ErrorAction SilentlyContinue
            break
        }
        Start-Sleep -Seconds 15
    }
    if (-not $timedOut) { $tp.WaitForExit() }
    if ($timedOut) {
        Add-Content -LiteralPath $rawLog -Value ('TEST=TIMEOUT timeout_s=' + $TestWatchdogSeconds + '（父进程 PID ' + $tp.Id + ' 与子进程已按 PID 停止）')
        $global:LASTEXITCODE = 1
    } else {
        $global:LASTEXITCODE = $tp.ExitCode
    }
    if (Test-Path -LiteralPath $rawLog) { Get-Content -LiteralPath $rawLog }
}
Run-Step 'instance' 'INSTANCE=PASS' { & (Join-Path $scripts 'verify_instance.ps1') -Exe $Exe }
Run-Step 'tray' 'TRAY=PASS' { & (Join-Path $scripts 'verify_tray.ps1') -Exe $Exe }
Run-Step 'theme' 'THEMESHOTS=PASS' { & (Join-Path $scripts 'theme_shots.ps1') -Binary $Exe }
$themeOut = ''
if (-not ($Skip -contains 'theme')) {
    $themeLog = Join-Path $outDir 'theme.log'
    if (Test-Path -LiteralPath $themeLog) {
        $outLine = Select-String -LiteralPath $themeLog -Pattern '^out=' -ErrorAction SilentlyContinue | Select-Object -Last 1
        if ($outLine) { $themeOut = $outLine.Line.Substring(4).Trim() }
        # 2026-12-13（accept4，lead 授权）：theme 失败分支同样要回填截图目录。旧实现只认裸 `out=` 行，
        # 而 theme_shots 的末行是 `THEMESHOTS=PASS|FAIL out=<dir> …`（其前还有 THEMESHOTS_STOPBAR 行），
        # 从不输出裸 `out=` ⇒ uilocks 恒收到空目录（ERROR=shots_dir_empty、三项 SKIP reason=usage）。
        # 只补传参回填，不改 uilocks 任何判据。
        if (-not $themeOut) {
            $themeOutHit = Select-String -LiteralPath $themeLog -Pattern 'THEMESHOTS=(?:PASS|FAIL) out=(\S+)' -ErrorAction SilentlyContinue | Select-Object -Last 1
            if ($themeOutHit -and $themeOutHit.Matches.Count -gt 0) { $themeOut = $themeOutHit.Matches[0].Groups[1].Value.Trim() }
        }
    }
}
# ── uilocks（界面回退锁；非计分·记录态）────────────────────────────────────────────
# lead 2026-12-12 裁定（m01238）：界面修复尚未开始，三条锁基线 3/3 FAIL 属预期；该步只记录状态，
# 不得拉红整体 ACCEPT。判据：修复完成后同一命令必须输出 UI_LOCKS=PASS passed=3，否则视为回退。
# L3 是近似判据（浮条 bar=absent 时只能间接约束卡片右缘），不得解读为"已证明不压滚动条"。
if (-not ($Skip -contains 'theme') -and -not ($Skip -contains 'uilocks')) {
    $uiLockScript = Join-Path $scripts 'ui_layout_locks.ps1'
    $uiShots = $UiLocksShotsDir
    if (-not $uiShots) { $uiShots = $themeOut }
    $uiLog = Join-Path $outDir 'uilocks.log'
    $uiJson = Join-Path $outDir 'uilocks.json'
    $uiText = 'UILOCKS=SKIP reason=script_missing'
    if (Test-Path -LiteralPath $uiLockScript) {
        Set-SandboxEnv
        $uiCode = 0
        try {
            $uiRaw = & $uiLockScript -ShotsDir $uiShots -Out $uiJson *>&1
            if ($null -ne $uiRaw) { $uiRaw | ForEach-Object { $_.ToString() } | Set-Content -LiteralPath $uiLog -Encoding UTF8 }
            if ($null -ne $LASTEXITCODE) { $uiCode = $LASTEXITCODE }
        } catch {
            ($_ | Out-String) | Set-Content -LiteralPath $uiLog -Encoding UTF8
            $uiCode = 1
        }
        $uiSummary = Select-String -LiteralPath $uiLog -Pattern '^UI_LOCKS=' -ErrorAction SilentlyContinue | Select-Object -Last 1
        $uiText = if ($uiSummary) { $uiSummary.Line.Trim() + ' exit=' + $uiCode } else { 'UILOCKS=UNKNOWN exit=' + $uiCode }
    }
    # ok 只用于表格呈现；noscore 标记让它不进 passed/failed 计分
    [void]$results.Add([pscustomobject]@{ item = 'uilocks'; ok = ($uiText -match '^UI_LOCKS=PASS'); text = $uiText; sec = 0; noscore = $true })
    Say ('[record] uilocks  ' + $uiText + '  （非计分：界面未修时基线预期 FAIL，修复后须转 PASS）')
}
Run-Step 'tabfunc' 'TABFUNC=PASS' {
    & (Join-Path $scripts 'tab_funcs.ps1') -Binary $Exe
    if (-not (Assert-RunZenRestored $runBaseline)) { $global:LASTEXITCODE = 1 }
}
# 2026-12-12：smoke / perf 统一显式透传被测二进制（smoke.ps1 自解析 -Binary、perf_probe.ps1 有 -Exe），
# 冻结副本（哈希与 release 一致）也能整链跑，不再因"路径不是 release 默认值"而跳过两项。
Run-Step 'smoke' 'SMOKE=PASS' { & (Join-Path $scripts 'smoke.ps1') -Binary $Exe }
Run-Step 'perf' 'PERF_IDLE=PASS' {
    $perfStart = Get-Date
    # 不用 [void](...) 包住：那会把函数内 Say 输出的 PERF_SEED 行一起吞掉（第一版实测缺行）
    Sync-SandboxRealConfig
    & (Join-Path $scripts 'perf_probe.ps1') -Exe $Exe
    Assert-SandboxLogPath 'idle' $perfStart
    Assert-SandboxRuleCount ([datetime](Get-Item -LiteralPath $Exe).LastWriteTime)
}
if ($WithSoak) {
    $soak = Join-Path $scripts 'soak.ps1'
    if (Test-Path $soak) { Run-Step 'soak' 'SOAK=PASS' { & $soak -Minutes $SoakMinutes -Exe $Exe } }
    else { Say '[skip] soak（scripts\soak.ps1 不存在）' }
}

# 全流程结束后：系统代理与根证书回读断言（最后一层红线）
$sysProxyOk = Assert-SysProxyUnchanged $proxyBaseline
$certAfter = Get-ZenRootCerts
$certDiff = @($certAfter | Where-Object { $certBaseline -notcontains $_ }) + @($certBaseline | Where-Object { $certAfter -notcontains $_ })
if ($certDiff.Count -eq 0) {
    Say ('SYSSTATE_CERT=PASS zen_root_certs=' + $certAfter.Count + '（与运行前一致；未安装/未删除证书）')
    $certOk = $true
} else {
    Say ('SYSSTATE_CERT=FAIL 运行前后 Zen 根证书集合变化：' + ($certDiff -join '; '))
    $certOk = $false
}
[void]$results.Add([pscustomobject]@{ item = 'sysproxy'; ok = $sysProxyOk; text = $(if ($sysProxyOk) { 'SYSSTATE_PROXY=PASS' } else { 'SYSSTATE_PROXY=FAIL' }); sec = 0 })
[void]$results.Add([pscustomobject]@{ item = 'rootcert'; ok = $certOk; text = $(if ($certOk) { 'SYSSTATE_CERT=PASS' } else { 'SYSSTATE_CERT=FAIL' }); sec = 0 })

# 被测件稳定性：运行期间 exe 不得被替换（2026-12-12 实测有并行代理在 00:31:23 重建 release）
$exeShaAfter = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash
$exeStable = ($exeShaAfter -eq $exeShaBefore)
Say ('EXE_SHA256_AFTER=' + $exeShaAfter + ' EXE_STABLE=' + $(if ($exeStable) { 'PASS' } else { 'FAIL（被测件运行期间被替换）' }))
[void]$results.Add([pscustomobject]@{ item = 'exe-stable'; ok = $exeStable; text = $(if ($exeStable) { 'EXE_STABLE=PASS' } else { 'EXE_STABLE=FAIL' }); sec = 0 })

# 根库证书审计（依据 docs/CA_AUDIT_20261213.md）：根库 Zen 证书 >2 张、或出现来路不明 CA 即判红。
# 必须用子进程调用：cert_audit.ps1 末尾有 exit，直接 & 调用会提前终止本脚本。
$certAuditPath = Join-Path $PSScriptRoot 'cert_audit.ps1'
$certText = 'CERT_AUDIT=FAIL（脚本缺失）'
$certRc = 1
if (Test-Path -LiteralPath $certAuditPath) {
    $certHost = if (Get-Command pwsh -ErrorAction SilentlyContinue) { 'pwsh' } else { 'powershell.exe' }
    $certRaw = & $certHost -NoProfile -File $certAuditPath -ProjectRoot (Split-Path -Parent $PSScriptRoot) -Quiet 2>&1
    $certRc = $LASTEXITCODE
    $certLine = @($certRaw | ForEach-Object { $_.ToString() } | Where-Object { $_ -match '^CERT_AUDIT=' }) | Select-Object -Last 1
    if ($certLine) { $certText = $certLine }
    else { $certText = 'CERT_AUDIT=FAIL（无结论行）' }
}
Say $certText
[void]$results.Add([pscustomobject]@{ item = 'cert-audit'; ok = ($certRc -eq 0); text = $certText; sec = 0 })

$scored = @($results | Where-Object { -not $_.noscore })
$passed = @($scored | Where-Object { $_.ok }).Count
$failed = @($scored | Where-Object { -not $_.ok }).Count
$results | Select-Object item, ok, text, sec | Format-Table -AutoSize | Out-String -Width 200 | Write-Output
$results | ConvertTo-Json -Depth 3 | Set-Content -Path (Join-Path $outDir 'accept.json') -Encoding UTF8
Say ("sandbox=" + $sandboxRoot)
Say ("out=" + $outDir)
$uiRow = $results | Where-Object { $_.item -eq 'uilocks' } | Select-Object -First 1
$uiNote = if ($uiRow) { '（uilocks: ' + $uiRow.text + ' 记录态，不计入通过率）' } else { '' }
Say ("ACCEPT=" + $(if ($failed -eq 0) { 'PASS' } else { 'FAIL' }) + ' passed=' + $passed + ' failed=' + $failed + $uiNote)
if ($failed -gt 0) { exit 1 } else { exit 0 }
