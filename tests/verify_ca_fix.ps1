# theme=cert-fix status=active date=2026-12-09
<#
.SYNOPSIS
  zen-plus-rs 证书管理修复（CA_FIX）的真机验收脚本。

.DESCRIPTION
  参数 -Mode 选择验收项；每项成功时打印固定标记并以 0 退出，失败抛错并非 0 退出。

    Contract      只读：打印当前 rootCA.pem 的 SHA-1 指纹、--ca-status 判定、库内证书数
    Baseline      只读：把当前用户 Root 库的 SHA-1 指纹集合写入基线文件
    FailurePath   失败路径：目标 CA 未安装、库里存在同名干扰证书时，--uninstall-ca 必须
                  EXIT=1 且库内指纹集合不变（证明没有退化成按 CN 删除）；结束时删除干扰证书
    EdgeInput     边界输入：SHA-1 指纹格式（空串 / "abc" 标准向量）单测
    Consumer      共享状态消费者：GUI 设置页 CaStoreState 文案单测（读库结果驱动）
    StoreRestore  只读：当前库指纹集合必须与基线完全一致

  安全边界：只按「精确 SHA-1 指纹」增删本脚本自己创建的干扰证书；不按 CN 删除任何证书；
  任何失败路径都在 finally 里按指纹清理干扰证书，跑完证书库必须回到实验前状态。
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Contract', 'Baseline', 'FailurePath', 'EdgeInput', 'Consumer', 'StoreRestore')]
    [string]$Mode
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$script:Root = Split-Path -Parent $PSScriptRoot
$script:TempDir = Join-Path $script:Root '测试临时'
$script:BaselineFile = Join-Path $script:TempDir 'ca-store-baseline.txt'
$script:DecoyDer = Join-Path $script:TempDir 'ca-decoy-same-cn.der'
$script:CommonName = 'Zen Personal CA'

function Get-TargetDir {
    $cfg = Join-Path $script:Root '.cargo\config.toml'
    $m = Select-String -LiteralPath $cfg -Pattern 'target-dir\s*=\s*"([^"]+)"' | Select-Object -First 1
    if (-not $m) {
        throw "未在 $cfg 找到 target-dir（脚本依赖 .cargo/config.toml 的纯 ASCII 构建目录，见 docs/ENVIRONMENT.md）"
    }
    return $m.Matches[0].Groups[1].Value
}

function Get-ZenExe {
    $exe = Join-Path (Get-TargetDir) 'release\zen-plus-rs.exe'
    if (-not (Test-Path -LiteralPath $exe)) {
        throw "找不到 release 可执行文件：$exe（先跑 build.ps1 build --release）"
    }
    return $exe
}

function Get-CaPemPath {
    return (Join-Path $env:LOCALAPPDATA 'Zen\ca\rootCA.pem')
}

function Get-CaThumbprint {
    $pemPath = Get-CaPemPath
    if (-not (Test-Path -LiteralPath $pemPath)) {
        throw "缺少当前 CA 文件：$pemPath"
    }
    $pem = Get-Content -LiteralPath $pemPath -Raw
    $m = [regex]::Match($pem, '-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----')
    if (-not $m.Success) {
        throw "rootCA.pem 里没有 PEM 证书块：$pemPath"
    }
    $b64 = ($m.Groups[1].Value -replace '\s', '')
    $der = [Convert]::FromBase64String($b64)
    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$der)
    return $cert.GetCertHashString().ToUpperInvariant()
}

function Get-StoreThumbprints {
    # certutil 把证书 SHA-1 打在同一行的「证书哈希(sha1): <hex>」里；只认 sha1 标签，
    # 不能按「整行 40 位十六进制」匹配（那会把上面一行的序列号也算进来）。
    $out = (& certutil -user -store Root 2>&1 | Out-String)
    $set = @([regex]::Matches($out, '(?im)sha1[^0-9a-f\r\n]{0,12}([0-9a-f]{40})') |
            ForEach-Object { $_.Groups[1].Value.ToUpperInvariant() } | Sort-Object -Unique)
    return $set
}

function Invoke-Zen {
    param([string[]]$Arguments)
    $exe = Get-ZenExe
    $out = (& $exe @Arguments 2>&1 | Out-String)
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $out }
}

function Invoke-BuildScript {
    param([string[]]$Arguments)
    $build = Join-Path $script:Root 'build.ps1'
    $out = (& pwsh -NoProfile -ExecutionPolicy Bypass -File $build @Arguments 2>&1 | Out-String)
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $out }
}

function New-DecoyCaDer {
    # 生成一张与生产 CA 同 Subject（O=Irbis, CN=Zen Personal CA）但不同指纹的自签 CA，只写文件不入库。
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    try {
        $dn = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new(
            "O=Irbis, CN=$($script:CommonName)")
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            $dn, $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $basic = [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new(
            $true, $false, 0, $true)
        $usage = [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign -bor
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign, $true)
        $req.CertificateExtensions.Add($basic)
        $req.CertificateExtensions.Add($usage)
        $cert = $req.CreateSelfSigned((Get-Date).AddDays(-1), (Get-Date).AddDays(1))
        [System.IO.File]::WriteAllBytes($script:DecoyDer, $cert.Export('Cert'))
        return $cert.GetCertHashString().ToUpperInvariant()
    }
    finally {
        $rsa.Dispose()
    }
}

function Add-StoreCert {
    param([string]$DerPath)
    $out = (& certutil -f -addstore -user Root $DerPath 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) {
        throw "certutil -addstore 失败（exit=$LASTEXITCODE）：$out"
    }
}

function Remove-StoreCertByThumbprint {
    param([string]$Thumbprint)
    $out = (& certutil -delstore -user Root $Thumbprint 2>&1 | Out-String)
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $out }
}

function Join-Set {
    param([string[]]$Set)
    return (($Set | Sort-Object) -join ',')
}

New-Item -ItemType Directory -Force -Path $script:TempDir | Out-Null

switch ($Mode) {
    'Contract' {
        $target = Get-CaThumbprint
        $res = Invoke-Zen -Arguments @('--ca-status')
        if ($res.ExitCode -eq 2) {
            throw "读取 CA 安装状态失败：$($res.Output)"
        }
        $installed = ($res.ExitCode -eq 0)
        $count = (Get-StoreThumbprints).Count
        Write-Host "CONTRACT_OK thumbprint=$target installed=$installed store_count=$count exit=$($res.ExitCode)"
    }

    'Baseline' {
        $set = Get-StoreThumbprints
        Set-Content -LiteralPath $script:BaselineFile -Value $set -Encoding Ascii
        Write-Host "BASELINE_OK count=$($set.Count) baseline=$($script:BaselineFile)"
    }

    'FailurePath' {
        $target = Get-CaThumbprint
        $before = Get-StoreThumbprints
        if ($before -contains $target) {
            throw "前置不满足：目标 CA $target 已在库中（本用例要求「未安装」，先恢复基线）"
        }
        $decoy = New-DecoyCaDer
        try {
            Add-StoreCert -DerPath $script:DecoyDer
            $withDecoy = Get-StoreThumbprints
            if (-not ($withDecoy -contains $decoy)) {
                throw "同名干扰证书未入店：$decoy"
            }
            $res = Invoke-Zen -Arguments @('--uninstall-ca')
            if ($res.ExitCode -ne 1) {
                throw "期望 EXIT=1（目标 CA 未安装时必须报错），实际 $($res.ExitCode)：$($res.Output)"
            }
            if ($res.Output -notmatch '未删除任何证书') {
                throw "错误信息缺少「未删除任何证书」：$($res.Output)"
            }
            if ($res.Output -notmatch [regex]::Escape($target)) {
                throw "错误信息未带目标指纹 $target：$($res.Output)"
            }
            $after = Get-StoreThumbprints
            if (-not ($after -contains $decoy)) {
                throw "同名干扰证书被误删（缺陷 1 未修复）：$decoy"
            }
            if ((Join-Set -Set $after) -ne (Join-Set -Set $withDecoy)) {
                throw "证书库内容发生变化：before=$($withDecoy -join ',') after=$($after -join ',')"
            }
            Write-Host "FAILURE_PATH_OK target=$target decoy_kept=$decoy"
        }
        finally {
            $clean = Remove-StoreCertByThumbprint -Thumbprint $decoy
            if ($clean.ExitCode -ne 0) {
                Write-Warning "清理同名干扰证书失败（必须人工按指纹 $decoy 清理）：$($clean.Output)"
            }
        }
    }

    'EdgeInput' {
        $res = Invoke-BuildScript -Arguments @('test', '-p', 'zen-net', '--lib', 'sha1_thumbprint_matches_windows_thumbprint_format')
        if ($res.ExitCode -ne 0) {
            throw "SHA-1 指纹格式单测失败（exit=$($res.ExitCode)）：$($res.Output)"
        }
        if ($res.Output -notmatch '1 passed') {
            throw "单测输出未包含 1 passed：$($res.Output)"
        }
        Write-Host "EDGE_INPUT_OK sha1_vectors=empty,abc"
    }

    'Consumer' {
        $res = Invoke-BuildScript -Arguments @('test', '-p', 'zen-gui', '--bin', 'zen-plus-rs', 'ca_store_state_label_is_driven_by_store_result')
        if ($res.ExitCode -ne 0) {
            throw "GUI 状态文案单测失败（exit=$($res.ExitCode)）：$($res.Output)"
        }
        if ($res.Output -notmatch '1 passed') {
            throw "单测输出未包含 1 passed：$($res.Output)"
        }
        Write-Host "CONSUMER_OK gui_ca_store_state=1"
    }

    'StoreRestore' {
        if (-not (Test-Path -LiteralPath $script:BaselineFile)) {
            throw "缺少基线文件：$($script:BaselineFile)（先跑 -Mode Baseline）"
        }
        $baseline = @(Get-Content -LiteralPath $script:BaselineFile |
                Where-Object { $_ } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
        $now = Get-StoreThumbprints
        $diff = @(Compare-Object -ReferenceObject $baseline -DifferenceObject $now)
        if ($diff.Count -gt 0) {
            $text = ($diff | ForEach-Object { "$($_.SideIndicator)$($_.InputObject)" }) -join ' '
            throw "证书库状态与基线不一致：$text"
        }
        Write-Host "STORE_RESTORED count=$($now.Count) baseline=$($baseline.Count)"
    }
}
