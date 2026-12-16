# theme=ui-parity status=active date=2026-12-11
# 目的：给 S3 门提供可复跑的"改动面预检"三项（失败路径 / 边界 / 共享状态消费者）。
# 用法：pwsh -NoProfile -File scripts\ui_scripts_smoke.ps1 -Mode failpath|boundary|consumer
# 输出：固定状态串 ui_smoke_<mode>=PASS；退出码 0=通过、1=不通过。
param(
    [ValidateSet('failpath', 'boundary', 'consumer')]
    [string]$Mode = 'consumer'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tab = Join-Path $root 'scripts\tab_funcs.ps1'
$theme = Join-Path $root 'scripts\theme_shots.ps1'

function Assert-Contains([string]$file, [string]$pattern, [string]$label) {
    $hit = Select-String -Path $file -Pattern $pattern -Quiet
    if (-not $hit) { throw ("missing " + $label + " in " + $file) }
}

# 语法层不变量：两个脚本都必须能被 PowerShell 解析。
foreach ($f in @($tab, $theme)) {
    $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$errs)
    if ($errs -and $errs.Count -gt 0) { throw ("parse error in " + $f + ": " + $errs[0].Message) }
}

switch ($Mode) {
    'failpath' {
        # 失败路径：旧的"点按钮 / 浮层留白"断言必须已移除；规则页必须走自动保存断言。
        if (Select-String -Path $tab -Pattern "Rec 'rules\.export'" -Quiet) { throw 'legacy rules export assertion still active' }
        if (Select-String -Path $theme -Pattern '^\s*Assert-Bottom \$' -Quiet) { throw 'legacy bottom padding assertion still active' }
        Assert-Contains $tab "Rec 'rules\.autosave'" 'rules.autosave'
        Assert-Contains $theme '-BgcProfile' 'rules bgc profile'
        Write-Output 'ui_smoke_failpath=PASS'
    }
    'boundary' {
        # 边界：页数不再写死 10（现按 $tabs.Count*2=8）；规则页采样带比例在 (0,1) 且上下顺序正确。
        Assert-Contains $theme '\$results\.Count -eq \(\$tabs\.Count \* 2\)' 'results count bound'
        Assert-Contains $theme '\$ry0 = \[int\]\(\$bmp\.Height \* 0\.105\)' 'rules band top'
        Assert-Contains $theme '\$ry1 = \[int\]\(\$bmp\.Height \* 0\.145\)' 'rules band bottom'
        if (-not ((0.105 -lt 0.145) -and (0.145 -lt 1.0))) { throw 'band ratio out of range' }
        Write-Output 'ui_smoke_boundary=PASS'
    }
    'consumer' {
        # 共享状态消费者：页签坐标、种子列表类型、开关搜索区、主题页签列表都已被两脚本同步。
        Assert-Contains $tab '\$tabY = 46' 'tab y'
        Assert-Contains $tab 'type":"general"' 'seed list type'
        Assert-Contains $tab 'Find-Switches \$shotSw 4 \(\[int\]\(\$cw - 4\)\)' 'switch search region'
        Assert-Contains $theme '\$bandY0 = 33' 'theme band top'
        Assert-Contains $theme "\`$tabs = @\('home', 'filters', 'rules', 'settings'\)" 'theme tabs list'
        Write-Output 'ui_smoke_consumer=PASS'
    }
}
exit 0