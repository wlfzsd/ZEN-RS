# theme=证书审计 status=active date=2026-12-13
<#
.SYNOPSIS
  根库 Zen 证书审计：张数超限或出现「来路不明」的 Zen CA 即判红，并逐张标注来源。

.DESCRIPTION
  背景见 docs/CA_AUDIT_20261213.md：产品默认只用一张共享 CA（%LocalAppData%\Zen\ca）；
  测试沙箱用 --ca-dir 生成各自 CA 属正常隔离；事故形态是「沙箱 CA 被 --install-ca 装进根库后没卸载」，
  以及「沙箱用未受信任 CA 做 MITM，浏览器报证书错误却没人发现」。

.PARAMETER ProjectRoot
  仓库根，用于扫描 测试临时\**\ca\rootCA.pem 建立指纹→目录映射。默认取脚本的上级目录。

.PARAMETER MaxZen
  允许的 Zen 证书张数上限，默认 2（共享 CA + Go 原版在用那张）。

.PARAMETER Quiet
  只输出结论行。

.EXAMPLE
  pwsh -NoProfile -File scripts\cert_audit.ps1

.EXAMPLE
  pwsh -NoProfile -File scripts\cert_audit.ps1 -ProjectRoot 'E:\...\Zen上游代理插件' -MaxZen 2

.OUTPUTS
  末行 CERT_AUDIT=PASS|FAIL；退出码 0=通过、1=不通过（可接进验收脚本）

.NOTES
  只读脚本：不装、不删、不改任何证书。删除残留证书必须人工确认后执行：
    certutil -user -delstore Root <指纹>
#>
param(
    [string]$ProjectRoot = '',
    [int]$MaxZen = 2,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

if (-not $ProjectRoot) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}

function Get-CertFromPemFile {
    param([string]$Path)
    $text = Get-Content -LiteralPath $Path -Raw
    $m = [regex]::Match($text, '-----BEGIN CERTIFICATE-----(?<b64>[\s\S]*?)-----END CERTIFICATE-----')
    if (-not $m.Success) { return $null }
    $b64 = ($m.Groups['b64'].Value -replace '\s', '')
    try {
        return New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,[Convert]::FromBase64String($b64))
    } catch {
        return $null
    }
}

$storeZen = @(Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -match 'Zen' })

$sharedPem = Join-Path $env:LOCALAPPDATA 'Zen\ca\rootCA.pem'
$sharedThumb = $null
if (Test-Path -LiteralPath $sharedPem) {
    $c = Get-CertFromPemFile -Path $sharedPem
    if ($c) { $sharedThumb = $c.Thumbprint }
}

$sandbox = @{}
$sandboxRoot = Join-Path $ProjectRoot '测试临时'
if (Test-Path -LiteralPath $sandboxRoot) {
    foreach ($f in @(Get-ChildItem -LiteralPath $sandboxRoot -Recurse -Filter 'rootCA.pem' -File -ErrorAction SilentlyContinue)) {
        $c = Get-CertFromPemFile -Path $f.FullName
        if ($c -and -not $sandbox.ContainsKey($c.Thumbprint)) {
            $sandbox[$c.Thumbprint] = $f.FullName
        }
    }
}

$rows = foreach ($cert in $storeZen) {
    $src = '未知'
    if ($sharedThumb -and $cert.Thumbprint -eq $sharedThumb) {
        $src = '共享 CA（产品默认，应保留）'
    } elseif ($cert.Thumbprint -eq '2C88BCA687B112EFF9A9FB2863B0C9D22579DC8D') {
        $src = 'Go 原版 Zen（用户在用，应保留）'
    } elseif ($sandbox.ContainsKey($cert.Thumbprint)) {
        $src = '沙箱残留: ' + $sandbox[$cert.Thumbprint]
    }
    [pscustomobject]@{
        指纹     = $cert.Thumbprint
        生效日期 = $cert.NotBefore.ToString('yyyy-MM-dd')
        来源     = $src
    }
}

$unknown = @($rows | Where-Object { $_.来源 -eq '未知' })
$fail = ($storeZen.Count -gt $MaxZen) -or ($unknown.Count -gt 0)

if (-not $Quiet) {
    if ($rows.Count -gt 0) {
        $rows | Format-Table -AutoSize | Out-String -Width 220 | Write-Output
    } else {
        Write-Output '根库中没有 Zen 证书'
    }
    Write-Output ("共享 CA 指纹: " + $(if ($sharedThumb) { $sharedThumb } else { '（未生成）' }))
    Write-Output ("根库 Zen 张数: {0}（上限 {1}）" -f $storeZen.Count, $MaxZen)
    if ($unknown.Count -gt 0) {
        Write-Output ("来路不明: {0} 张 —— 用 certutil -user -store Root <指纹> 查看后人工确认是否残留" -f $unknown.Count)
    }
    if ($storeZen.Count -gt $MaxZen) {
        Write-Output '超限：沙箱 CA 装了没卸载（见 docs/CA_AUDIT_20261213.md 第 3 节）'
    }
}

Write-Output ("CERT_AUDIT=" + $(if ($fail) { 'FAIL' } else { 'PASS' }))
exit $(if ($fail) { 1 } else { 0 })
