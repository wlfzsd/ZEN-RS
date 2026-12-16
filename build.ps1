# theme=rust-port status=active date=2026-12-09
<#
.SYNOPSIS
  Cargo 包装器：自动挑选最新的 MSVC 环境（vcvars64）+ Windows SDK，并用 rustc 自带的 rust-lld 链接。

.DESCRIPTION
  为什么需要包装器（本机两个环境问题）：
    1) 未安装 vswhere.exe → rustc 默认找不到 link.exe；
    2) 本机 vcvars64.bat 探测不到 WindowsSdkDir → LIB 里没有 kernel32.lib（LNK1181）。
  本脚本用 vcvars64 取回 MSVC 环境、按 Lib 目录最高版本补全 SDK 路径，再执行 cargo。

  关于"为什么曾经只用 MSVC 2019"（2026-12-09 修订）：
    - 本机唯一装好的是 VS2019 Community（MSVC 14.29）；`C:\Program Files\Microsoft Visual Studio\2022`
      是个空目录，没有可用工具集；
    - 更重要的是：MSVC 在这里**只提供链接器与 import lib**，不参与代码生成（Rust 用 LLVM 生成目标码），
      所以换 VS 大版本对运行时性能几乎无影响；
    - 真正该升级的是链接器 → 改用 rustc 自带的 `rust-lld`（与 rustc 同版本的 LLVM lld，
      比 link.exe 快、产物略小）：实测全新构建 1m48s / 12,695,040 字节，link.exe 为 12,727,296 字节。
    - 若以后装了 VS2022(17)/VS2026(18) 的 Build Tools，本脚本的探测顺序会自动选最新的，
      不需要改任何东西（探测顺序：VS18 > VS2022 > VS2019，同版本内 BuildTools > Community > Pro > Ent）。

  链接器选择（可用环境变量覆盖）：
    - 默认 rust-lld（存在才用；不存在则回退 link.exe）；
    - 想强制用 link.exe：`$env:ZEN_LINKER='link'`；
    - 已自行设置 RUSTFLAGS 时不再注入（尊重调用方）。

  用法：
    pwsh -NoProfile -ExecutionPolicy Bypass -File build.ps1 check --workspace
    pwsh -NoProfile -ExecutionPolicy Bypass -File build.ps1 test  --workspace
    pwsh -NoProfile -ExecutionPolicy Bypass -File build.ps1 build --release
  注意：**不声明 param()**，否则 `cargo build -p zen-core` 里的 `-p` 会被 PowerShell 当成自己的参数。
#>

$ErrorActionPreference = 'Stop'
$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$cargoArgList = $args

# ---- 0. 子命令识别 + test 模式硬判据（2026-12-11）----
# 事故（lead 派单 m00992 / docs/BLOCK_DIFF.md 残余⑦）：cargo 早退时输出里只有
# 参数回显、没有 `test result: ok`，脚本照旧 exit 0，等于把"没跑测试"当"测试通过"。
# 依据: zen-plus-rs/build.ps1:192-193（cargo 调用的唯一位置，此前只透传退出码）
# 移除条件：cargo 自身保证 "test 子命令退出 0 ⇒ 至少跑过一个测试且全部通过"（当前不保证）。
$subCmd = ''
foreach ($argItem in $cargoArgList) {
    $argText = [string]$argItem
    if (-not $argText.StartsWith('-')) { $subCmd = $argText; break }
}
$isTestMode = ($subCmd -ieq 'test')
$testNoRun = $false
foreach ($argItem in $cargoArgList) {
    if ([string]$argItem -ieq '--no-run') { $testNoRun = $true }
}

function Test-CargoTestRun {
    param([string[]]$Lines)
    $hasOk = $false
    $hasFailure = $false
    $hasCompileError = $false
    foreach ($ln in $Lines) {
        if (-not $ln) { continue }
        if ($ln -match 'test result: ok\.') { $hasOk = $true }
        if ($ln -match 'test result: FAILED') { $hasFailure = $true }
        if ($ln -match 'error\[E[0-9]+\]:') { $hasCompileError = $true }
        if ($ln -match '^error: could not compile') { $hasCompileError = $true }
        if ($ln -match '^error: test failed') { $hasFailure = $true }
    }
    [pscustomobject]@{ HasOk = $hasOk; HasFailure = $hasFailure; HasCompileError = $hasCompileError }
}

# ---- 1. 选最新 vcvars64.bat ----
$vsRoots = @(
    'C:\Program Files\Microsoft Visual Studio',
    'C:\Program Files (x86)\Microsoft Visual Studio'
)
$editions = @('BuildTools', 'Community', 'Professional', 'Enterprise', 'Preview')
$vsBat = $null
foreach ($major in @('18', '2022', '2019')) {
    foreach ($root in $vsRoots) {
        foreach ($edition in $editions) {
            $cand = Join-Path $root "$major\$edition\VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path -LiteralPath $cand) { $vsBat = $cand; break }
        }
        if ($vsBat) { break }
    }
    if ($vsBat) { break }
}
if (-not $vsBat) {
    Write-Error "vcvars64.bat not found under VS 18/2022/2019 (editions: $($editions -join '/'))"
    exit 3
}

# vcvars 输出的环境里已包含原始 PATH，这里把 cargo 目录放最前面。
$lines = & cmd.exe /c "`"$vsBat`" >nul 2>&1 && set"
if ($LASTEXITCODE -ne 0) {
    Write-Error "failed to load vcvars64 environment from $vsBat (exit $LASTEXITCODE)"
    exit 3
}

$imported = 0
foreach ($line in $lines) {
    if ($line -match '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
        $key = $matches[1]
        $val = $matches[2]
        if ($key -ieq 'Path') {
            $env:Path = "$cargoBin;$val"
        }
        else {
            Set-Item -Path "Env:$key" -Value $val -ErrorAction SilentlyContinue
        }
        $imported++
    }
}
if ($imported -lt 5) {
    Write-Error "vcvars64 environment import looks broken (only $imported vars) from $vsBat"
    exit 3
}

# ---- 2. Windows SDK 补全 ----
# 本机 vcvars64 没探测到 WindowsSdkDir，LIB 里只剩 MSVC 目录，link 时报
# "LNK1181: 无法打开输入文件 kernel32.lib"（rust-lld 同样需要这些 .lib）。
$sdkRoot = 'C:\Program Files (x86)\Windows Kits\10'
$sdkLibRoot = Join-Path $sdkRoot 'Lib'
$sdkVerName = $null
if (Test-Path -LiteralPath $sdkLibRoot) {
    $sdkVer = Get-ChildItem -LiteralPath $sdkLibRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if ($sdkVer) {
        $sdkVerName = $sdkVer.Name
        $libAdds = @(
            (Join-Path $sdkRoot "Lib\$sdkVerName\um\x64"),
            (Join-Path $sdkRoot "Lib\$sdkVerName\ucrt\x64")
        )
        $incAdds = @(
            (Join-Path $sdkRoot "Include\$sdkVerName\um"),
            (Join-Path $sdkRoot "Include\$sdkVerName\ucrt"),
            (Join-Path $sdkRoot "Include\$sdkVerName\shared"),
            (Join-Path $sdkRoot "Include\$sdkVerName\winrt")
        )
        foreach ($p in $libAdds) {
            if ((Test-Path -LiteralPath $p) -and ($env:LIB -notlike "*$p*")) { $env:LIB = "$($env:LIB);$p" }
        }
        foreach ($p in $incAdds) {
            if ((Test-Path -LiteralPath $p) -and ($env:INCLUDE -notlike "*$p*")) { $env:INCLUDE = "$($env:INCLUDE);$p" }
        }
    }
}

# 自检：kernel32.lib 必须能在 LIB 里找到，否则后面每个 crate 都会 LNK1181。
$kernelFound = $false
foreach ($p in ($env:LIB -split ';')) {
    if ($p -and (Test-Path -LiteralPath (Join-Path $p 'kernel32.lib'))) { $kernelFound = $true; break }
}
if (-not $kernelFound) {
    Write-Error "kernel32.lib not found in LIB ($env:LIB)"
    exit 4
}

# ---- 3. 链接器：默认 link.exe；rust-lld 改为可选（ZEN_LINKER=lld） ----
#
# 2026-12-09 实测改判：rust-lld 当全局链接器会**链不出带 C 代码的 crate 的 build script**——
# `zstd-sys`（zstd 的 C 源码经 cc 编译）在 `-C linker=rust-lld` 下产出物缺失，
# cargo 报 `could not execute process .../build_script_build (never executed)` + `拒绝访问 (os error 5)`；
# 同一工程 `ZEN_LINKER=link` 下 `check --package zen-rules` 退出码 0。
# 结论：rust-lld 只适合纯 Rust 目标，不能作为含 C 依赖（zstd/brotli）的默认链接器。
# 想用就显式 `$env:ZEN_LINKER='lld'`（仅纯 Rust 构建时）。
$linkerName = 'link.exe'
$linkerWhy = '默认：MSVC link.exe（rust-lld 无法链接含 C 代码的 build script，见上）'
$lldPath = $null
$toolchains = Get-ChildItem -LiteralPath (Join-Path $env:USERPROFILE '.rustup\toolchains') -Directory -ErrorAction SilentlyContinue
foreach ($tc in $toolchains) {
    $cand = Join-Path $tc.FullName 'lib\rustlib\x86_64-pc-windows-msvc\bin\rust-lld.exe'
    if (Test-Path -LiteralPath $cand) { $lldPath = $cand; break }
}
$wantLinker = $env:ZEN_LINKER
if (-not $wantLinker) { $wantLinker = 'link' }
if (($wantLinker -ieq 'lld') -and $lldPath) {
    $linkerName = 'rust-lld'
    $linkerWhy = '调用方显式 ZEN_LINKER=lld：仅适用于纯 Rust 构建'
    if (-not $env:RUSTFLAGS) {
        $env:RUSTFLAGS = '-C linker=rust-lld'
    }
    elseif ($env:RUSTFLAGS -notmatch 'linker=') {
        $env:RUSTFLAGS = "$($env:RUSTFLAGS) -C linker=rust-lld"
    }
}

# 自报生效工具链（规则30：生效值 + 来源 + 被覆盖的配置值）
$vsLabel = ($vsBat -replace '.*Visual Studio\\([^\\]+)\\([^\\]+)\\.*', 'VS$1/$2')
$linkerLabel = if ($linkerName -eq 'rust-lld') { "rust-lld ($lldPath)" } else { "$linkerName (link.exe via MSVC)" }
Write-Host "[build.ps1] vcvars = $vsLabel" -ForegroundColor DarkGray
Write-Host "[build.ps1] sdk     = $sdkVerName" -ForegroundColor DarkGray
Write-Host "[build.ps1] linker  = $linkerLabel  <- $linkerWhy" -ForegroundColor DarkGray
Write-Host "[build.ps1] rustflags = '$($env:RUSTFLAGS)'" -ForegroundColor DarkGray

# 固定工作目录为本脚本所在目录，这样从任意 cwd 调用都能找到 Cargo.toml。
Push-Location -LiteralPath $PSScriptRoot

# ---- 3.5 selftest：自测"假成功"判据（lead 要求：故意跑不存在的 -p，断言 exit≠0）----
# 依据: zen-plus-rs/build.ps1:192-193（原实现只透传退出码，无摘要校验）
# 移除条件：build.ps1 不再是门禁唯一入口时。
if ($subCmd -ieq 'selftest') {
    $selftestFail = 0
    $selftestCases = @(
        @{ name = 'ok'; lines = [string[]]@('running 3 tests', 'test result: ok. 3 passed; 0 failed; 0 ignored'); want = $true },
        @{ name = 'missing-summary'; lines = [string[]]@('suite= zen-rules', 'Compiling zen-rules v0.1.0'); want = $false },
        @{ name = 'failed'; lines = [string[]]@('test result: FAILED. 0 passed; 1 failed'); want = $false },
        @{ name = 'compile-error'; lines = [string[]]@('error[E0599]: no method named `compact`'); want = $false }
    )
    foreach ($case in $selftestCases) {
        $caseResult = Test-CargoTestRun -Lines $case.lines
        $casePass = ($caseResult.HasOk -and -not $caseResult.HasFailure -and -not $caseResult.HasCompileError)
        if ($casePass -ne $case.want) {
            Write-Host "[build.ps1] SELFTEST-FAIL case=$($case.name) want=$($case.want) got ok=$($caseResult.HasOk) failed=$($caseResult.HasFailure) compile=$($caseResult.HasCompileError)" -ForegroundColor Red
            $selftestFail++
        }
    }
    & cargo test --release -p zz-build-selftest-package-does-not-exist 2>&1 | Select-Object -Last 3 | ForEach-Object { Write-Host $_ }
    $selftestLiveCode = $LASTEXITCODE
    if ($selftestLiveCode -eq 0) {
        Write-Host "[build.ps1] SELFTEST-FAIL live: 不存在的 -p 竟返回 0" -ForegroundColor Red
        $selftestFail++
    }
    if ($selftestFail -gt 0) {
        Write-Host "[build.ps1] SELFTEST=FAIL checks=$selftestFail" -ForegroundColor Red
        exit 1
    }
    Write-Host "[build.ps1] SELFTEST=OK synthetic=4 live-exit=$selftestLiveCode" -ForegroundColor Green
    exit 0
}

# 构建互斥（2026-12-10）：**按 target 目录**串行，同一 target 同时只允许一个 cargo 进程。
# 为什么需要：多个子代理并发 cargo 时，同一 target 会出现 LNK1104（无法打开输出文件）/
# 产物半写，表现为"莫名编译失败"，排查成本高且容易被误判成代码错误。
# 不同 target 目录互不影响，所以锁键取 target 路径的哈希；等待上限由
# `$env:ZEN_BUILD_LOCK_WAIT_SEC` 控制（默认 1800 秒，超时退出码 3）。
$lockTargetDir = $env:CARGO_TARGET_DIR
if (-not $lockTargetDir) { $lockTargetDir = Join-Path $PSScriptRoot 'target' }
$lockSha1 = [System.Security.Cryptography.SHA1]::Create()
try {
    $lockDigest = $lockSha1.ComputeHash([Text.Encoding]::UTF8.GetBytes($lockTargetDir.ToLowerInvariant()))
}
finally {
    $lockSha1.Dispose()
}
$lockHash = ([System.BitConverter]::ToString($lockDigest)).Replace('-', '').Substring(0, 10)
$lockWaitSec = 1800
if ($env:ZEN_BUILD_LOCK_WAIT_SEC) { $lockWaitSec = [int]$env:ZEN_BUILD_LOCK_WAIT_SEC }
$buildMutex = New-Object System.Threading.Mutex($false, ("Local\zen-build-" + $lockHash))
$lockTaken = $false
try {
    $lockTaken = $buildMutex.WaitOne([TimeSpan]::FromSeconds($lockWaitSec))
    if (-not $lockTaken) {
        Write-Host "[build.ps1] 等锁超时 ${lockWaitSec}s（target=$lockTargetDir）：同一 target 上仍有 cargo 在跑" -ForegroundColor Red
        $code = 3
    }
    else {
        Write-Host "[build.ps1] target-lock acquired  target=$lockTargetDir" -ForegroundColor DarkGray
        if ($isTestMode) {
            $captured = New-Object System.Collections.Generic.List[string]
            & cargo @cargoArgList 2>&1 | ForEach-Object { $line = [string]$_; $captured.Add($line); Write-Host $line }
            $code = $LASTEXITCODE
            if ($code -eq 0) {
                if ($testNoRun) {
                    Write-Host "[build.ps1] test --no-run：只构建不跑用例，跳过 test 摘要校验" -ForegroundColor DarkGray
                }
                else {
                    $testVerdict = Test-CargoTestRun -Lines $captured.ToArray()
                    if (-not $testVerdict.HasOk) {
                        Write-Host "[build.ps1] TEST-SUMMARY-MISSING：cargo 退出 0 但输出无 'test result: ok'，按失败处理（exit 1）" -ForegroundColor Red
                        $code = 1
                    }
                    elseif ($testVerdict.HasFailure -or $testVerdict.HasCompileError) {
                        Write-Host "[build.ps1] TEST-FAILURE-MARKERS：输出含 FAILED/编译错误标记，按失败处理（exit 1）" -ForegroundColor Red
                        $code = 1
                    }
                }
            }
        }
        else {
            & cargo @cargoArgList
            $code = $LASTEXITCODE
        }
    }
}
finally {
    if ($lockTaken) { $buildMutex.ReleaseMutex() }
    $buildMutex.Dispose()
    Pop-Location
}
exit $code
