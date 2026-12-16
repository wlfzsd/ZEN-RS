# theme=parity status=active date=2026-12-10
<#
.SYNOPSIS
  同语料双引擎对拍编排器（Go 真源 vs Rust 移植）：固定输入 + 五指标 + 三种内存口径 + JSON/一行汇总。

.DESCRIPTION
  口径定义见 docs/PARITY_HARNESS.md（唯一真源，本文件不复制口径）。流程：
    1) 编排器自算清单哈希（31 个 *.cache.txt 逐一 SHA-256 → 汇总 SHA-256），并核对
       Go/Rust 两侧 JSON 里的 corpus_manifest_sha256 一致 —— 证明两次跑的是同一语料；
    2) 构建并运行 Rust 测量端（crates/zen-filter/examples/parity_engine.rs，
       生产入口 FilterEngine::add_list_text → compact/apply_badfilters/dedup）；
    3) 运行 Go 测量端（wt_probe/internal/networkrules/zz_parity_harness_test.go，
       生产同构管线 asset 分流 + 行去重 + ParseRule + Compact）；Go 出 JSON 行；
    4) 合并两侧 PARITY_JSON → 五指标对比表 + 单行 PARITY_SUMMARY + 落盘 JSON；
    5) 可选 -Baseline 门禁（阈值见文档 §4），-WriteBaseline 生成基线。

  固定输入：
    - 语料目录（默认 测试临时\bigcfg-20261210-0407\data\filters，枚举 *.cache.txt）
    - URL 清单（默认 测试临时\wt_probe\internal\ruletree\testdata\urls.txt，两侧同文件同 sha256）
    - 每侧单进程串行、轮数固定（默认 5 轮；请求耗时默认采样前 2000 个 URL ×2 变体）；
      计时/内存绝不进决策哈希（DECISION_HASH_GUARD.md:113-116）。

.NOTES
  必须用 pwsh（PowerShell 7）运行：脚本含中文且输出按 UTF-8 读写；powershell.exe 5.1 下
  无 BOM 的 UTF-8 脚本会按本地代码页解析中文（乱码但不影响逻辑，仍建议 pwsh）。
  本脚本只读业务源码、只编译/运行测量程序与测试，不改任何业务逻辑与系统设置。

.EXAMPLE
  pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/parity_engine.ps1
  pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/parity_engine.ps1 -Rounds 5 -WriteBaseline
  pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/parity_engine.ps1 -Baseline 测试临时/parity/parity-baseline.json
#>

[CmdletBinding()]
param(
    [string]$CorpusDir = '',
    [string]$UrlsFile = '',
    [int]$Rounds = 5,
    [int]$LatencyUrls = 2000,
    [string]$OutDir = '',
    [string]$RustRepo = '',
    [string]$GoWorktree = '',
    [string]$BuildScript = '',
    [string]$TargetDir = 'E:\zen-dev-target',
    [int]$GoTimeoutMin = 30,
    [string]$Baseline = '',
    [switch]$WriteBaseline
)

$ErrorActionPreference = 'Stop'

# ---- 0. 路径解析（先回显绝对路径再执行；规则6）----
$pwshExe = (Get-Process -Id $PID).Path
if (-not $pwshExe) { $pwshExe = 'pwsh' }
$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptRoot
$workspaceRoot = Split-Path -Parent $repoRoot
if (-not $RustRepo) { $RustRepo = $repoRoot }
if (-not $BuildScript) { $BuildScript = Join-Path $RustRepo 'build.ps1' }
if (-not $GoWorktree) { $GoWorktree = Join-Path $workspaceRoot '测试临时\wt_probe' }
if (-not $CorpusDir) { $CorpusDir = Join-Path $workspaceRoot '测试临时\bigcfg-20261210-0407\data\filters' }
if (-not $UrlsFile) { $UrlsFile = Join-Path $GoWorktree 'internal\ruletree\testdata\urls.txt' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (-not $OutDir) { $OutDir = Join-Path $RustRepo '测试临时\parity' }

Write-Host "[parity] stamp      = $stamp"
Write-Host "[parity] rust repo  = $RustRepo"
Write-Host "[parity] go worktree= $GoWorktree"
Write-Host "[parity] corpus dir = $CorpusDir"
Write-Host "[parity] urls file  = $UrlsFile"
Write-Host "[parity] target dir = $TargetDir"
Write-Host "[parity] rounds     = $Rounds"
Write-Host "[parity] latency URLs= 前 $LatencyUrls 个（×2 变体/轮）"

foreach ($p in @($RustRepo, $GoWorktree)) {
    if (-not (Test-Path -LiteralPath $p)) { Write-Host "[parity] 路径不存在：$p" -ForegroundColor Red; exit 2 }
}
foreach ($p in @($BuildScript, $CorpusDir, $UrlsFile)) {
    if (-not (Test-Path -LiteralPath $p)) { Write-Host "[parity] 输入不存在：$p" -ForegroundColor Red; exit 2 }
}
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
function Write-Utf8File([string]$path, [string]$text) {
    [System.IO.File]::WriteAllText($path, $text, $utf8NoBom)
}

function Get-CorpusManifest([string]$dir) {
    $files = Get-ChildItem -LiteralPath $dir -Filter '*.cache.txt' -File | Sort-Object Name
    if ($files.Count -eq 0) { throw "语料目录没有 *.cache.txt：$dir" }
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($file in $files) {
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $name = $file.Name -replace '\.cache\.txt$', ''
        $parts.Add("$name`t$hash`n")
    }
    $concat = [System.Text.Encoding]::UTF8.GetBytes(($parts -join ''))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $sha.ComputeHash($concat)
    }
    finally {
        $sha.Dispose()
    }
    $manifest = ($digest | ForEach-Object { $_.ToString('x2') }) -join ''
    $totalBytes = ($files | Measure-Object -Property Length -Sum).Sum
    return [pscustomobject]@{
        Files = $files.Count
        Bytes = [int64]$totalBytes
        ManifestSha256 = $manifest
        Names = @($files | ForEach-Object { $_.Name -replace '\.cache\.txt$', '' })
    }
}

function Get-ParityJson([string]$logPath, [string]$engineTag) {
    if (-not (Test-Path -LiteralPath $logPath)) { throw "缺少日志：$logPath" }
    $content = [System.IO.File]::ReadAllText($logPath, [System.Text.Encoding]::UTF8)
    $jsonMatches = [regex]::Matches($content, '(?m)^PARITY_JSON .*$')
    if ($jsonMatches.Count -eq 0) { throw "$engineTag 日志里没有 PARITY_JSON 行（见 $logPath）" }
    $line = $jsonMatches[$jsonMatches.Count - 1].Value
    $jsonText = $line.Substring($line.IndexOf('PARITY_JSON ') + 'PARITY_JSON '.Length)
    try {
        return ($jsonText | ConvertFrom-Json)
    }
    catch {
        throw "$engineTag 的 PARITY_JSON 无法解析：$($_.Exception.Message)"
    }
}

function Show-LogTail([string]$logPath, [int]$lineCount = 25) {
    if (-not (Test-Path -LiteralPath $logPath)) { return }
    Write-Host "---- $logPath (tail $lineCount) ----" -ForegroundColor DarkYellow
    $all = [System.IO.File]::ReadAllLines($logPath, [System.Text.Encoding]::UTF8)
    $start = [Math]::Max(0, $all.Count - $lineCount)
    for ($i = $start; $i -lt $all.Count; $i++) { Write-Host $all[$i] -ForegroundColor DarkYellow }
    Write-Host '----' -ForegroundColor DarkYellow
}

# 逐行比对两侧判定向量 TSV（variant\tblock\tredirect\turl）。
# 只做差异定位，不替代 verdict_hash 判定；哈希仍是门禁判据（见文档 §4）。
function Get-VerdictDiff([string]$goFile, [string]$rustFile, [int]$maxSamples = 10) {
    if (-not (Test-Path -LiteralPath $goFile) -or -not (Test-Path -LiteralPath $rustFile)) {
        return [pscustomobject]@{ available = $false; reason = '判定向量文件缺失' }
    }
    $goLines = [System.IO.File]::ReadAllLines($goFile, [System.Text.Encoding]::UTF8)
    $rustLines = [System.IO.File]::ReadAllLines($rustFile, [System.Text.Encoding]::UTF8)
    if ($goLines.Count -ne $rustLines.Count) {
        return [pscustomobject]@{
            available = $true
            total_mismatch = -1
            block_diff = $null
            redirect_diff = $null
            line_count_go = $goLines.Count
            line_count_rust = $rustLines.Count
            samples = @()
        }
    }
    $total = 0
    $blockDiff = 0
    $redirectDiff = 0
    $samples = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $goLines.Count; $i++) {
        if ($goLines[$i] -cne $rustLines[$i]) {
            $total++
            $goParts = $goLines[$i] -split "`t", 4
            $rustParts = $rustLines[$i] -split "`t", 4
            if ($goParts[1] -ne $rustParts[1]) { $blockDiff++ }
            if ($goParts[2] -ne $rustParts[2]) { $redirectDiff++ }
            if ($samples.Count -lt $maxSamples) {
                $samples.Add([pscustomobject]@{
                        line = $i + 1
                        variant = $goParts[0]
                        url = $goParts[3]
                        go_block = $goParts[1]
                        rust_block = $rustParts[1]
                        go_redirect = $goParts[2]
                        rust_redirect = $rustParts[2]
                    })
            }
        }
    }
    return [pscustomobject]@{
        available = $true
        total_mismatch = $total
        block_diff = $blockDiff
        redirect_diff = $redirectDiff
        line_count_go = $goLines.Count
        line_count_rust = $rustLines.Count
        # 注意：这里不能写 @($samples)——PowerShell 在 [pscustomobject]@{…} 内
        # 对泛型 List 用 @() 会抛 "Argument types do not match"（已实测复现），
        # 必须用 ToArray()。
        samples = $samples.ToArray()
    }
}

# ---- 1. 编排器独立自算清单哈希（失败路径：目录里没有 *.cache.txt → 报错并 exit 2）----
try {
    $manifest = Get-CorpusManifest $CorpusDir
}
catch {
    Write-Host "[parity] $($_.Exception.Message)" -ForegroundColor Red
    exit 2
}
Write-Host "[parity] corpus files=$($manifest.Files) bytes=$($manifest.Bytes) manifest=$($manifest.ManifestSha256)"
$urlHash = (Get-FileHash -LiteralPath $UrlsFile -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "[parity] urls sha256=$urlHash"

$env:CARGO_TARGET_DIR = $TargetDir
$env:ZEN_PARITY_LATENCY_LIMIT = "$LatencyUrls"
Write-Host "[parity] 生效 CARGO_TARGET_DIR=$env:CARGO_TARGET_DIR  ZEN_PARITY_LATENCY_LIMIT=$env:ZEN_PARITY_LATENCY_LIMIT"

# 逐请求判定向量（两侧同格式 TSV：variant\tblock\tredirect\turl；仅用于差异定位，不参与哈希）
$rustVerdicts = Join-Path $OutDir "verdicts-rust-$stamp.tsv"
$goVerdicts = Join-Path $OutDir "verdicts-go-$stamp.tsv"

# ---- 2. Rust 测量端 ----
$rustLog = Join-Path $OutDir "rust-run-$stamp.log"
Write-Host '[parity] rust: 构建并运行 parity_engine（生产入口装载）…'
$env:ZEN_PARITY_VERDICTS = $rustVerdicts
$rustOutput = & $pwshExe -NoProfile -ExecutionPolicy Bypass -File $BuildScript run --release -p zen-filter --features real-rules --example parity_engine -- $CorpusDir $UrlsFile "$Rounds" 'rust' 2>&1
$rustExit = $LASTEXITCODE
Write-Utf8File $rustLog (($rustOutput | Out-String).TrimEnd() + "`n")
if ($rustExit -ne 0) {
    Write-Host "[parity] Rust 侧失败 exit=$rustExit" -ForegroundColor Red
    Show-LogTail $rustLog 30
    exit 12
}

# ---- 3. Go 测量端 ----
$goLog = Join-Path $OutDir "go-run-$stamp.log"
Write-Host '[parity] go: 运行 zz_parity_harness_test（生产同构装载）…'
$parityEnvNames = @('ZEN_PARITY', 'ZEN_PARITY_DIR', 'ZEN_PARITY_URLS', 'ZEN_PARITY_ROUNDS', 'ZEN_PARITY_TAG', 'ZEN_PARITY_LATENCY_LIMIT', 'ZEN_PARITY_VERDICTS')
$savedParityEnv = @{}
foreach ($name in $parityEnvNames) {
    $savedParityEnv[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
$env:ZEN_PARITY = '1'
$env:ZEN_PARITY_DIR = $CorpusDir
$env:ZEN_PARITY_URLS = $UrlsFile
$env:ZEN_PARITY_ROUNDS = "$Rounds"
$env:ZEN_PARITY_TAG = 'go'
$env:ZEN_PARITY_VERDICTS = $goVerdicts
Push-Location -LiteralPath $GoWorktree
try {
    $goOutput = & go test ./internal/networkrules -run '^TestZZParityHarness$' -v -count=1 -timeout "$GoTimeoutMin`m" 2>&1
    $goExit = $LASTEXITCODE
}
finally {
    Pop-Location
    foreach ($name in $parityEnvNames) {
        $savedValue = $savedParityEnv[$name]
        if ($null -eq $savedValue) {
            [Environment]::SetEnvironmentVariable($name, $null, 'Process')
        }
        else {
            Set-Item -Path "Env:$name" -Value $savedValue
        }
    }
}
Write-Utf8File $goLog (($goOutput | Out-String).TrimEnd() + "`n")
if ($goExit -ne 0) {
    Write-Host "[parity] Go 侧失败 exit=$goExit" -ForegroundColor Red
    Show-LogTail $goLog 30
    exit 13
}

$rustJson = Get-ParityJson $rustLog 'rust'
$goJson = Get-ParityJson $goLog 'go'

# ---- 4. 固定输入一致性核对（同语料证明）----
$checks = [ordered]@{    manifest_orchestrator = $manifest.ManifestSha256
    manifest_go = [string]$goJson.corpus_manifest_sha256
    manifest_rust = [string]$rustJson.corpus_manifest_sha256
    manifest_match = ([string]$goJson.corpus_manifest_sha256 -eq $manifest.ManifestSha256) -and ([string]$rustJson.corpus_manifest_sha256 -eq $manifest.ManifestSha256)
    files_go = [int]$goJson.corpus_files
    files_rust = [int]$rustJson.corpus_files
    files_match = ([int]$goJson.corpus_files -eq $manifest.Files) -and ([int]$rustJson.corpus_files -eq $manifest.Files)
    urls_orchestrator = $urlHash
    urls_go = [string]$goJson.urls_sha256
    urls_rust = [string]$rustJson.urls_sha256
    urls_match = ([string]$goJson.urls_sha256 -eq $urlHash) -and ([string]$rustJson.urls_sha256 -eq $urlHash)
    urls_used_go = [int]$goJson.urls_used
    urls_used_rust = [int]$rustJson.urls_used
    urls_used_match = ([int]$goJson.urls_used -eq [int]$rustJson.urls_used)
}
foreach ($key in @('manifest_match', 'files_match', 'urls_match', 'urls_used_match')) {
    $verdict = if ($checks[$key]) { 'PASS' } else { 'FAIL' }
    $color = if ($checks[$key]) { 'Green' } else { 'Red' }
    Write-Host "[parity] check $key = $verdict" -ForegroundColor $color
}
if (-not ($checks.manifest_match -and $checks.files_match -and $checks.urls_match)) {
    Write-Host '[parity] 固定输入不一致（两次跑的不是同一语料/URL 清单），拒绝产出对比结论。' -ForegroundColor Red
    exit 11
}

# ---- 4b. 判定向量逐行比对（差异定位，不替代哈希门禁）----
Write-Host '[parity] 判定向量逐行比对（差异定位，不替代哈希门禁）…'
$decisionDiff = Get-VerdictDiff $goVerdicts $rustVerdicts
if ($decisionDiff.available) {
    Write-Host ("[parity] decision diff: mismatch={0} block={1} redirect={2} lines go/rust={3}/{4}" -f $decisionDiff.total_mismatch, $decisionDiff.block_diff, $decisionDiff.redirect_diff, $decisionDiff.line_count_go, $decisionDiff.line_count_rust)
    foreach ($sample in $decisionDiff.samples) {
        Write-Host ("  [diff] line={0} {1} {2}  go(block={3},redirect={4})  rust(block={5},redirect={6})" -f $sample.line, $sample.variant, $sample.url, $sample.go_block, $sample.go_redirect, $sample.rust_block, $sample.rust_redirect)
    }
}
else {
    Write-Host "[parity] decision diff 不可用：$($decisionDiff.reason)" -ForegroundColor Yellow
}

# ---- 5. 五指标对比表（数字全部来自本轮两侧 JSON；旧值只在文档里按行号引用）----
$goCounts = $goJson.counts
$rustCounts = $rustJson.counts
$goMem = $goJson.memory_3
$rustMem = $rustJson.memory_3
$goTime = $goJson.timings_ms
$rustTime = $rustJson.timings_ms
$goLat = $goJson.latency_us
$rustLat = $rustJson.latency_us

Write-Host ''
Write-Host '==================== 五指标并列（本轮实测） ===================='
Write-Host ("[1] 存储条数        go  : primary={0} exceptions={1} total={2}（parse_ok={3} removed={4}）" -f $goCounts.stored_primary, $goCounts.stored_exceptions, $goCounts.stored_total, $goCounts.parsed_total, $goCounts.removed_by_finalize)
Write-Host ("                      rust: primary={0} exceptions={1} total={2}（parse_ok={3} removed={4} badfilter={5} dedup={6}）" -f $rustCounts.stored_primary, $rustCounts.stored_exceptions, $rustCounts.stored_total, $rustCounts.parsed_total, $rustCounts.removed_by_finalize, $rustCounts.badfilter_removed, $rustCounts.dedup_removed)
Write-Host ("[2] 每规则字节      go  : live_heap={0:N1}B private_ws={1:N1}B working_set={2:N1}B" -f $goJson.bytes_per_rule_3.live_heap, $goJson.bytes_per_rule_3.private_workingset, $goJson.bytes_per_rule_3.workingset)
Write-Host ("                      rust: live_heap={0:N1}B private_ws={1:N1}B working_set={2:N1}B" -f $rustJson.bytes_per_rule_3.live_heap, $rustJson.bytes_per_rule_3.private_workingset, $rustJson.bytes_per_rule_3.workingset)
Write-Host ("[2b] 三口径原始值   go  : live_heap={0:N1}MB private_ws={1:N1}MB working_set={2:N1}MB" -f ($goMem.live_heap_bytes / 1048576.0), ($goMem.private_workingset_bytes / 1048576.0), ($goMem.workingset_bytes / 1048576.0))
Write-Host ("                      rust: live_heap={0:N1}MB private_ws={1:N1}MB working_set={2:N1}MB" -f ($rustMem.live_heap_bytes / 1048576.0), ($rustMem.private_workingset_bytes / 1048576.0), ($rustMem.workingset_bytes / 1048576.0))
Write-Host ("[3] 决策哈希        verdict: go={0} rust={1} → {2}" -f $goJson.decision.verdict_hash, $rustJson.decision.verdict_hash, $(if ($goJson.decision.verdict_hash -eq $rustJson.decision.verdict_hash) { 'MATCH' } else { 'MISMATCH' }))
Write-Host ("                      detail : go={0} rust={1}（仅同引擎回归用，跨引擎不可比）" -f $goJson.decision.detail_hash, $rustJson.decision.detail_hash)
Write-Host ("                      requests={0} blocked go/rust={1}/{2} redirected go/rust={3}/{4} applied go/rust={5}/{6}" -f $goJson.decision.requests, $goJson.decision.blocked, $rustJson.decision.blocked, $goJson.decision.redirected, $rustJson.decision.redirected, $goJson.decision.applied, $rustJson.decision.applied)
Write-Host ("[4] 装载耗时        go  : load={0:N0}ms finalize={1:N0}ms total={2:N0}ms" -f $goTime.load, $goTime.finalize, $goTime.total)
Write-Host ("                      rust: load={0:N0}ms finalize={1:N0}ms total={2:N0}ms" -f $rustTime.load, $rustTime.finalize, $rustTime.total)
Write-Host ("[5] 请求耗时        go  : p50={0:N2}µs p95={1:N2}µs mean={2:N2}µs samples={3}" -f $goLat.p50, $goLat.p95, $goLat.mean, $goLat.samples)
Write-Host ("                      rust: p50={0:N2}µs p95={1:N2}µs mean={2:N2}µs samples={3}" -f $rustLat.p50, $rustLat.p95, $rustLat.mean, $rustLat.samples)
Write-Host '================================================================'

# ---- 6. 合并 JSON + 一行汇总 ----
$merged = [ordered]@{
    stamp = $stamp
    host = $env:COMPUTERNAME
    corpus = [ordered]@{ dir = $CorpusDir; files = $manifest.Files; bytes = $manifest.Bytes; manifest_sha256 = $manifest.ManifestSha256 }
    urls = [ordered]@{ path = $UrlsFile; sha256 = $urlHash; used_go = $checks.urls_used_go; used_rust = $checks.urls_used_rust; rounds = $Rounds }
    checks = $checks
    decision_diff = $decisionDiff
    go = $goJson
    rust = $rustJson
}
$jsonText = $merged | ConvertTo-Json -Depth 12
$mergedPath = Join-Path $OutDir "parity-$stamp.json"
$latestPath = Join-Path $OutDir 'parity-latest.json'
Write-Utf8File $mergedPath $jsonText
Write-Utf8File $latestPath $jsonText
Write-Host "[parity] 合并 JSON = $mergedPath"

$verdictCheck = if ($goJson.decision.verdict_hash -eq $rustJson.decision.verdict_hash) { 'MATCH' } else { 'MISMATCH' }
$oneLine = "PARITY_SUMMARY stamp=$stamp manifest=$($manifest.ManifestSha256) files=$($manifest.Files) bytes=$($manifest.Bytes) urls=$urlHash rounds=$Rounds " +
    "go_stored=$($goCounts.stored_total) rust_stored=$($rustCounts.stored_total) " +
    "go_bpr_live=$([Math]::Round($goJson.bytes_per_rule_3.live_heap, 1)) rust_bpr_live=$([Math]::Round($rustJson.bytes_per_rule_3.live_heap, 1)) " +
    "go_load_ms=$([Math]::Round($goTime.load, 0)) rust_load_ms=$([Math]::Round($rustTime.load, 0)) " +
    "go_p95_us=$([Math]::Round($goLat.p95, 2)) rust_p95_us=$([Math]::Round($rustLat.p95, 2)) " +
    "verdict=$verdictCheck decision_diff=$($decisionDiff.total_mismatch) manifest_check=PASS"
Write-Host $oneLine

# ---- 7. 基线门禁（可选；阈值见 docs/PARITY_HARNESS.md §4，默认宽阈值防噪音误报）----
$gate = 'SKIP'
$gateExit = 0
if ($WriteBaseline) {
    $baselinePath = Join-Path $OutDir 'parity-baseline.json'
    Write-Utf8File $baselinePath $jsonText
    Write-Host "[parity] 基线已写入 $baselinePath（口径：同一语料/URL 清单/轮数）"
    $gate = 'BASELINE_WRITTEN'
}

if ($Baseline) {
    if (-not (Test-Path -LiteralPath $Baseline)) { Write-Host "[parity] 基线不存在：$Baseline" -ForegroundColor Red; exit 2 }
    $base = ([System.IO.File]::ReadAllText($Baseline, [System.Text.Encoding]::UTF8) | ConvertFrom-Json)
    $failures = New-Object System.Collections.Generic.List[string]
    $warnings = New-Object System.Collections.Generic.List[string]
    if ($base.corpus.manifest_sha256 -ne $manifest.ManifestSha256) {
        $failures.Add('baseline.corpus.manifest_sha256 != 本轮（基线不是同一语料，禁止比较）')
    }
    foreach ($engine in @('rust', 'go')) {
        $cur = $merged[$engine]
        $old = $base.$engine
        if ($null -eq $old) { continue }
        if ($cur.decision.verdict_hash -ne $old.decision.verdict_hash) {
            if ($engine -eq 'rust') { $failures.Add("rust 决策哈希漂移 $($old.decision.verdict_hash) -> $($cur.decision.verdict_hash)") }
            else { $warnings.Add("go 决策哈希漂移 $($old.decision.verdict_hash) -> $($cur.decision.verdict_hash)") }
        }
        if ($engine -eq 'rust') {
            $oldPer = [double]$old.bytes_per_rule_3.live_heap
            $newPer = [double]$cur.bytes_per_rule_3.live_heap
            $limitPer = $oldPer * 1.05
            if ($newPer -gt $limitPer) { $failures.Add("rust live 每规则字节 $([Math]::Round($newPer,1))B > 基线 $([Math]::Round($oldPer,1))B ×1.05=$([Math]::Round($limitPer,1))B") }
            $oldLoad = [double]$old.timings_ms.total
            $newLoad = [double]$cur.timings_ms.total
            $limitLoad = $oldLoad * 1.20
            if ($newLoad -gt $limitLoad) { $failures.Add("rust 装载总耗时 $([Math]::Round($newLoad,0))ms > 基线 $([Math]::Round($oldLoad,0))ms ×1.20=$([Math]::Round($limitLoad,0))ms") }
            $oldP95 = [double]$old.latency_us.p95
            $newP95 = [double]$cur.latency_us.p95
            $limitP95 = $oldP95 * 1.20
            if ($newP95 -gt $limitP95) { $failures.Add("rust p95 $([Math]::Round($newP95,2))us > 基线 $([Math]::Round($oldP95,2))us ×1.20=$([Math]::Round($limitP95,2))us") }
        }
    }
    foreach ($w in $warnings) { Write-Host "[parity][WARN] $w" -ForegroundColor Yellow }
    if ($failures.Count -gt 0) {
        foreach ($f in $failures) { Write-Host "[parity][FAIL] $f" -ForegroundColor Red }
        $gate = 'FAIL'
        $gateExit = 1
    }
    else {
        $gate = 'PASS'
        Write-Host '[parity] 基线门禁 PASS（决策哈希一致；rust 内存/耗时在阈值内）' -ForegroundColor Green
    }
}

Write-Host "PARITY_GATE $gate"
exit $gateExit
