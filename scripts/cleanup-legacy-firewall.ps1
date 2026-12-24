# 清理旧版"防火墙围栏"遗留物
#
# 历史版本在 Windows 上采用 "系统代理 + 防火墙围栏" 的定向方式；现在已收敛为
# 纯 DLL 注入（guard steer），相关代码与卸载逻辑均已移除。若机器上曾运行过旧版
# 本，请执行一次本脚本清理：
#   1. 停止仍在运行的围栏进程（guard transparent，只有它带 --fence-scope/--no-system-proxy）
#   2. 删除旧版写入的防火墙规则组 AgenticGuard
#   3. 可选：把 Windows 防火墙恢复到"三档关闭"（仅在旧版曾经开启过时使用）
#   4. 可选：清理旧版系统代理回滚文件（proxy-state.json）
#
# 用法：
#   pwsh -NoProfile -File .\scripts\cleanup-legacy-firewall.ps1            # 交互确认
#   pwsh -NoProfile -File .\scripts\cleanup-legacy-firewall.ps1 -Yes
#   pwsh -NoProfile -File .\scripts\cleanup-legacy-firewall.ps1 -DryRun
#   pwsh -NoProfile -File .\scripts\cleanup-legacy-firewall.ps1 -DisableFirewall
param(
    [string]$InstallDir = 'C:\ProgramData\AgenticGuard',
    [switch]$DisableFirewall,
    [switch]$Yes,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
function Write-Step([string]$text) { Write-Host ("[cleanup] " + $text) }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$fenceProcesses = @()
Get-CimInstance Win32_Process -Filter "Name='guard.exe'" -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.CommandLine -match 'transparent') { $fenceProcesses += $_ }
}
$rules = @()
try { $rules = @(Get-NetFirewallRule -Group 'AgenticGuard' -ErrorAction SilentlyContinue) } catch { }
$proxyState = Join-Path $InstallDir 'proxy-state.json'

Write-Step ("围栏进程：" + $(if ($fenceProcesses.Count) { ($fenceProcesses | ForEach-Object { "$($_.ProcessId)" }) -join ',' } else { '无' }))
Write-Step ("防火墙规则（组 AgenticGuard）：" + $rules.Count + " 条")
Write-Step ("系统代理回滚文件：" + $(if (Test-Path $proxyState) { $proxyState } else { '无' }))
Write-Step ("当前用户是否管理员：" + $elevated)
Write-Step ("防火墙档位：" + ((netsh advfirewall show allprofiles state 2>&1 | Select-String -Pattern 'State|状态' | ForEach-Object { $_.Line.Trim() }) -join ' | '))

if ($DryRun) {
    Write-Step 'DryRun：不做任何修改。'
    return
}
if (-not $elevated) { throw '需要管理员权限：请以“管理员身份”运行，或先用 -DryRun 查看将执行的操作。' }
if (-not $Yes) {
    $answer = Read-Host '确认清理旧版防火墙围栏遗留物？输入 yes 继续'
    if ($answer -ne 'yes') { Write-Step '已取消'; return }
}

foreach ($process in $fenceProcesses) {
    Write-Step ("停止围栏进程 pid=" + $process.ProcessId)
    Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue
}

if ($rules.Count -gt 0) {
    Write-Step ("删除防火墙规则组 AgenticGuard（" + $rules.Count + " 条）")
    Remove-NetFirewallRule -Group 'AgenticGuard' -ErrorAction SilentlyContinue
    $remaining = @(Get-NetFirewallRule -Group 'AgenticGuard' -ErrorAction SilentlyContinue)
    Write-Step ("删除后剩余：" + $remaining.Count + " 条")
} else {
    Write-Step '没有需要删除的防火墙规则'
}

if (Test-Path $proxyState) {
    Write-Step "删除系统代理回滚文件 $proxyState"
    Remove-Item $proxyState -Force -ErrorAction SilentlyContinue
}

if ($DisableFirewall) {
    Write-Step '把 Windows 防火墙恢复为三档关闭（旧版曾开启时的回滚）'
    netsh advfirewall set allprofiles state off | Out-Null
}

Write-Step '清理完成。'
Write-Step '注意：已被旧版注入 Hook DLL 的进程需要重启才会恢复原生网络行为。'
