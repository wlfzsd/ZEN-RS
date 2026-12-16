# theme=zen-gui status=oneoff date=2026-12-11
# 「测试上游」验收桩：在 -Port 上监听，收到连接后等 -DelayMs 毫秒再关闭，可重复启动。
#
# 用法：
#   pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\ui_upstream_stub.ps1 -Port 19901 -DelayMs 500
# 输出：`<n> ms 桩已就绪`（n = DelayMs；GUI 自动化脚本用「输出行 + 端口 LISTEN」双源判定就绪）。
# 退出码：0=正常退出（Ctrl+C/被终止）；2=端口被占用（桩未启动，便于重复启动时区分）。
#
# 注意：本桩只做「accept → 延迟 → close」，不实现 HTTP/SOCKS 协议；
# 客户端 TCP 三次握手由内核完成，连接本身不携带延迟（2026-12-11 实测 connect 仍 ~7ms），
# 延迟只体现在「对端应用层什么时候关闭连接」上。

param(
    [Parameter(Mandatory = $true)][int]$Port,
    [Parameter(Mandatory = $true)][int]$DelayMs
)

$ErrorActionPreference = 'Stop'

$listener = $null
try {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
    $listener.Start(16)
}
catch {
    Write-Output ("端口 {0} 被占用，桩未启动：{1}" -f $Port, $_.Exception.Message)
    exit 2
}

try {
    Write-Output ("{0} ms 桩已就绪" -f $DelayMs)
    while ($true) {
        $client = $listener.AcceptTcpClient()
        try {
            Start-Sleep -Milliseconds $DelayMs
        }
        finally {
            $client.Close()
        }
    }
}
finally {
    if ($listener) { $listener.Stop() }
}
