[CmdletBinding()]
param(
    [string]$GuardSnapshot = 'http://127.0.0.1:18081/api/snapshot',
    [string]$GatewayHealth = '',
    [string]$GatewayResolveAddress = '',
    [string]$PublicURL = 'https://example.com',
    [string]$PlatformURL = 'https://gateway.example:9443/login',
    [string]$AIURL = 'https://api.deepseek.com/v1/chat/completions',
    [string]$AIResolveAddress = '',
    [string]$MITMCA = 'C:\ProgramData\AgenticGuard\pki\mitm-ca.crt',
    [switch]$FaultInjection
)

$ErrorActionPreference = 'Stop'
$result = [ordered]@{
    started_at = (Get-Date).ToUniversalTime().ToString('o')
    checks = [ordered]@{}
}

function Invoke-CurlStatus([string]$url, [string[]]$arguments = @()) {
    $output = & curl.exe -k -sS -o NUL -w '%{http_code}' --max-time 15 @arguments $url
    return [string]$output
}

function Add-Check([string]$name, [bool]$passed, $details) {
    $result.checks[$name] = [ordered]@{
        passed = $passed
        details = $details
    }
}

try {
    $tasks = @(Get-ScheduledTask -TaskName 'AgenticGuard Guard', 'AgenticGuard Network Safety')
    Add-Check 'tasks' (
        $tasks.Count -eq 2 -and
        ($tasks | Where-Object TaskName -eq 'AgenticGuard Guard').State -eq 'Running' -and
        ($tasks | Where-Object TaskName -eq 'AgenticGuard Network Safety').State -eq 'Running'
    ) ($tasks | Select-Object TaskName, State)

    $bridgeRule = Get-NetFirewallRule -DisplayName 'AgenticGuard WinDivert Bridge' -ErrorAction SilentlyContinue
    $bridgePort = if ($bridgeRule) {
        Get-NetFirewallPortFilter -AssociatedNetFirewallRule $bridgeRule -ErrorAction SilentlyContinue
    }
    $bridgeProgram = if ($bridgeRule) {
        Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $bridgeRule -ErrorAction SilentlyContinue
    }
    Add-Check 'bridge_firewall' (
        $bridgeRule -and
        $bridgeRule.Enabled -eq 'True' -and
        $bridgeRule.Direction -eq 'Inbound' -and
        $bridgeRule.Action -eq 'Allow' -and
        [string]$bridgePort.Protocol -eq 'TCP' -and
        [string]$bridgePort.LocalPort -eq '18082' -and
        [string]$bridgeProgram.Program -match '(?i)\\guard\.exe$'
    ) @{
        display_name = 'AgenticGuard WinDivert Bridge'
        enabled = $bridgeRule.Enabled
        direction = $bridgeRule.Direction
        action = $bridgeRule.Action
        protocol = $bridgePort.Protocol
        local_port = $bridgePort.LocalPort
        program = $bridgeProgram.Program
    }

    $snapshot = Invoke-RestMethod -Uri $GuardSnapshot -TimeoutSec 10
    Add-Check 'guard_health' ([bool]$snapshot.guard.ready) $snapshot.guard
    Add-Check 'network_intercept' (
        $snapshot.network_intercept.mode -eq 'windivert' -and
        $snapshot.network_intercept.ready -eq $true -and
        $snapshot.network_intercept.enabled -eq $true
    ) $snapshot.network_intercept

    $publicStatus = Invoke-CurlStatus $PublicURL
    Add-Check 'public_https' ($publicStatus -match '^(200|301|302|303|307|308)$') $publicStatus
    $platformStatus = Invoke-CurlStatus $PlatformURL
    Add-Check 'management_platform' ($platformStatus -eq '200') $platformStatus
    Add-Check 'gateway_health' ([bool]$snapshot.guard.ready) @{
        source = 'guard mTLS gateway heartbeat'
        ready = [bool]$snapshot.guard.ready
        proxy_enabled = [bool]$snapshot.guard.proxy_enabled
    }

    foreach ($port in 22, 3389) {
        $before = @(Invoke-RestMethod -Uri $GuardSnapshot -TimeoutSec 10).sessions
        $address = '1.1.1.1'
        $client = [System.Net.Sockets.TcpClient]::new()
        try {
            $connect = $client.ConnectAsync($address, $port)
            [void]$connect.Wait(1500)
        } catch { }
        finally { $client.Dispose() }
        Start-Sleep -Milliseconds 300
        $after = @(Invoke-RestMethod -Uri $GuardSnapshot -TimeoutSec 10).sessions
        $matched = @($after | Where-Object {
            [string]$_.destination -match (':' + $port + '$')
        })
        Add-Check ("pass_through_$port") ($matched.Count -eq 0) @{
            attempted = "${address}:$port"
            guard_sessions = $matched.Count
        }
    }

    $aiBody = '{"model":"deepseek-chat","messages":[{"role":"user","content":"connectivity probe"}],"max_tokens":1}'
    $aiArguments = @(
        '--noproxy', '*',
        '--ssl-no-revoke',
        '--cacert', $MITMCA,
        '-sS',
        '-o', 'NUL',
        '-w', '%{http_code}',
        '--max-time', '25',
        '-H', 'Content-Type: application/json',
        '-d', $aiBody
    )
    if ($AIResolveAddress) {
        $aiArguments += @(
            '--resolve',
            ('api.deepseek.com:443:' + $AIResolveAddress)
        )
    }
    $aiStatus = & curl.exe @aiArguments $AIURL
    Add-Check 'audited_ai_request' (@('200', '400', '401', '403') -contains [string]$aiStatus) $aiStatus

    Start-Sleep -Seconds 2
    $aiSessions = @((Invoke-RestMethod -Uri $GuardSnapshot -TimeoutSec 10).sessions | Where-Object {
        [string]$_.host -match '^api\.deepseek\.com' -and $_.route -eq 'gateway'
    })
    Add-Check 'ai_gateway_route' ($aiSessions.Count -gt 0) ($aiSessions | Select-Object -First 3)

    if ($FaultInjection) {
        $faultDirectory = Join-Path ([System.IO.Path]::GetTempPath()) (
            'agenticguard-fault-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $faultDirectory -Force | Out-Null
        $faultProcesses = @()
        try {
            for ($attempt = 0; $attempt -lt 3; $attempt++) {
                $faultProcesses += Start-Process -FilePath 'curl.exe' -ArgumentList @(
                    '--noproxy', '*',
                    '--silent',
                    '--show-error',
                    '--output', 'NUL',
                    '--write-out', '%{http_code}',
                    '--max-time', '10',
                    'http://1.1.1.1:81/agenticguard-fault'
                ) -RedirectStandardOutput (Join-Path $faultDirectory ("$attempt.status")) `
                    -RedirectStandardError (Join-Path $faultDirectory ("$attempt.log")) `
                    -PassThru
            }
            foreach ($faultProcess in $faultProcesses) {
                if (-not $faultProcess.WaitForExit(12000)) {
                    Stop-Process -Id $faultProcess.Id -Force -ErrorAction SilentlyContinue
                }
            }
        } finally {
            Remove-Item -LiteralPath $faultDirectory -Recurse -Force -ErrorAction SilentlyContinue
        }
        $degraded = $false
        for ($attempt = 0; $attempt -lt 15; $attempt++) {
            Start-Sleep -Seconds 1
            $state = (Invoke-RestMethod -Uri $GuardSnapshot -TimeoutSec 10).network_intercept
            if ($state.state -eq 'degraded' -and -not $state.enabled) {
                $degraded = $true
                break
            }
        }
        $duringCooldown = Invoke-CurlStatus $PublicURL
        $platformDuringCooldown = Invoke-CurlStatus $PlatformURL
        Add-Check 'circuit_breaker' (
            $degraded -and
            $duringCooldown -match '^(200|301|302|303|307|308)$' -and
            $platformDuringCooldown -eq '200'
        ) @{
            degraded = $degraded
            public_status = $duringCooldown
            platform_status = $platformDuringCooldown
        }
        $recovered = $false
        $state = $null
        for ($attempt = 0; $attempt -lt 75; $attempt++) {
            Start-Sleep -Seconds 1
            try {
                $state = (Invoke-RestMethod -Uri $GuardSnapshot -TimeoutSec 5).network_intercept
                if ($state.ready -and $state.enabled) {
                    $recovered = $true
                    break
                }
            } catch {
                # The independent safety watchdog intentionally stops Guard for
                # the direct-routing cooldown. Keep observing until it starts
                # the scheduled task again.
                $state = $null
            }
        }
        Add-Check 'automatic_recovery' $recovered $state
    }
} finally {
    $result.finished_at = (Get-Date).ToUniversalTime().ToString('o')
    $result.passed = @($result.checks.Values | Where-Object { -not $_.passed }).Count -eq 0
    $result | ConvertTo-Json -Depth 8
    if (-not $result.passed) { exit 1 }
}
