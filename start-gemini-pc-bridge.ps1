[CmdletBinding()]
param(
    [ValidateSet('cloudflared', 'tailscale', 'none')]
    [string]$Tunnel = 'cloudflared',

    [ValidateRange(1, 65535)]
    [int]$Port = 3847,

    [switch]$SkipBuild,
    [switch]$RotateSecrets
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$BridgeDir = Join-Path $RepoRoot 'mcp-bridge'
$DataDir = Join-Path $RepoRoot '.localdata\mcp-bridge'

function Import-DotEnvFile {
    param([string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath)) { return }
    foreach ($line in Get-Content -LiteralPath $FilePath -Encoding UTF8) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
        $eq = $trimmed.IndexOf('=')
        if ($eq -le 0) { continue }
        $key = $trimmed.Substring(0, $eq).Trim()
        if ($key -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { continue }
        $val = $trimmed.Substring($eq + 1).Trim()
        if (($val.StartsWith('"') -and $val.EndsWith('"') -and $val.Length -ge 2) -or
            ($val.StartsWith("'") -and $val.EndsWith("'") -and $val.Length -ge 2)) {
            $val = $val.Substring(1, $val.Length - 2)
        }
        $existing = [Environment]::GetEnvironmentVariable($key, 'Process')
        if ([string]::IsNullOrEmpty($existing) -and -not [string]::IsNullOrEmpty($val)) {
            [Environment]::SetEnvironmentVariable($key, $val, 'Process')
        }
    }
}

function Refresh-ProcessPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$machine;$user"
}

function Ensure-CliInstalled {
    param(
        [string]$CommandName,
        [string]$WingetId,
        [string]$DisplayName
    )
    if (Get-Command $CommandName -ErrorAction SilentlyContinue) { return }

    Write-Host ""
    Write-Host "$DisplayName ($CommandName) was not found on PATH." -ForegroundColor Yellow
    Write-Host "Required install command:" -ForegroundColor Yellow
    Write-Host "  winget install --id $WingetId -e" -ForegroundColor Cyan
    $answer = Read-Host "Run this install command now? [y/N]"
    if ($answer -notmatch '^(y|yes)$') {
        throw "$DisplayName is required for -Tunnel $Tunnel. Re-run after installing or use -Tunnel none."
    }

    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw "winget is not available. Please install $DisplayName manually and re-run."
    }

    & winget install --id $WingetId -e
    if ($LASTEXITCODE -ne 0) {
        throw "winget failed installing $DisplayName (exit code $LASTEXITCODE)."
    }

    Refresh-ProcessPath
    if (-not (Get-Command $CommandName -ErrorAction SilentlyContinue)) {
        throw "$DisplayName was installed, but '$CommandName' is not on PATH yet. Open a new PowerShell window and run this script again."
    }
}

Write-Host ""
Write-Host "=== Gemini Desktop MCP Bridge (antigravity-computer-use) ===" -ForegroundColor Cyan

# 1. Verify Node.js >= 22
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw "Node.js 22+ is required. Install Node.js LTS (>= 22) and re-run."
}
$nodeMajor = [int](& node -p "process.versions.node.split('.')[0]")
if ($LASTEXITCODE -ne 0 -or $nodeMajor -lt 22) {
    throw "Node.js >= 22 is required (detected major version: $nodeMajor)."
}

# 2. Load optional .env overrides (without committing secrets)
Import-DotEnvFile -FilePath (Join-Path $RepoRoot '.env')
Import-DotEnvFile -FilePath (Join-Path $BridgeDir '.env')

if (-not $PSBoundParameters.ContainsKey('Port') -and -not [string]::IsNullOrWhiteSpace($env:MCP_PORT)) {
    $Port = [int]$env:MCP_PORT
}

# 3. Install mcp-bridge dependencies if missing
if (-not (Test-Path -LiteralPath (Join-Path $BridgeDir 'node_modules'))) {
    Write-Host "Installing mcp-bridge npm dependencies..." -ForegroundColor Gray
    & npm --prefix $BridgeDir install
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install mcp-bridge dependencies."
    }
}

# 4. Build/verify native AxonHost.exe
if (-not $SkipBuild) {
    Write-Host "Verifying native Windows host (AxonHost.exe)..." -ForegroundColor Gray
    & node (Join-Path $RepoRoot 'server\build.mjs')
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to build/verify native Windows host."
    }
}

# 5. Ensure local data dir and credentials
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

$initArgs = @((Join-Path $BridgeDir 'src\init-credentials.mjs'), '--json')
if ($RotateSecrets) {
    $initArgs += '--rotate'
}
$credsJson = & node @initArgs
if ($LASTEXITCODE -ne 0) {
    throw "Failed to initialize mcp-bridge credentials."
}
$creds = $credsJson | ConvertFrom-Json

$healthUrl = "http://127.0.0.1:$Port/health"
$existingBridge = $false
try {
    $null = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 1
    $existingBridge = $true
} catch {
    $existingBridge = $false
}
if ($existingBridge) {
    throw "Port $Port already has an older MCP bridge responding at $healthUrl. Close the existing bridge window or run 'Get-Process node | Stop-Process', then try again (or pass -Port <other>)."
}

$gitCommit = ''
if (Get-Command git -ErrorAction SilentlyContinue) {
    try {
        $sha = (& git -C $RepoRoot rev-parse --short HEAD 2>$null)
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($sha)) {
            $gitCommit = $sha.Trim()
        }
    } catch {}
}

$tunnelProc = $null
$nodeProc = $null
$tailscaleStarted = $false
$publicBaseUrl = "http://127.0.0.1:$Port"

try {
    # 6. Start chosen HTTPS tunnel
    if ($Tunnel -eq 'cloudflared') {
        Ensure-CliInstalled -CommandName 'cloudflared' -WingetId 'Cloudflare.cloudflared' -DisplayName 'Cloudflare Tunnel (cloudflared)'
        $outLog = Join-Path $DataDir 'cloudflared.out.log'
        $errLog = Join-Path $DataDir 'cloudflared.err.log'
        Remove-Item -LiteralPath $outLog, $errLog -Force -ErrorAction SilentlyContinue

        if (-not [string]::IsNullOrWhiteSpace($env:CLOUDFLARED_TUNNEL_TOKEN)) {
            if ([string]::IsNullOrWhiteSpace($env:PUBLIC_BASE_URL)) {
                throw "CLOUDFLARED_TUNNEL_TOKEN is set, so PUBLIC_BASE_URL (https://your-domain.example) must also be set in mcp-bridge\.env."
            }
            $publicBaseUrl = $env:PUBLIC_BASE_URL.Trim().TrimEnd('/')
            Write-Host "Starting named Cloudflare Tunnel for $publicBaseUrl ..." -ForegroundColor Gray
            $tunnelProc = Start-Process -FilePath 'cloudflared' `
                -ArgumentList @('tunnel', '--no-autoupdate', 'run', '--token', $env:CLOUDFLARED_TUNNEL_TOKEN.Trim()) `
                -RedirectStandardOutput $outLog -RedirectStandardError $errLog `
                -WindowStyle Hidden -PassThru
        } else {
            Write-Host "Starting Cloudflare Quick Tunnel (trycloudflare.com)..." -ForegroundColor Gray
            $tunnelProc = Start-Process -FilePath 'cloudflared' `
                -ArgumentList @('tunnel', '--no-autoupdate', '--url', "http://127.0.0.1:$Port") `
                -RedirectStandardOutput $outLog -RedirectStandardError $errLog `
                -WindowStyle Hidden -PassThru

            $deadline = (Get-Date).AddSeconds(25)
            $matchedUrl = $null
            while ((Get-Date) -lt $deadline) {
                if ($tunnelProc.HasExited) {
                    $errTail = if (Test-Path -LiteralPath $errLog) { (Get-Content -LiteralPath $errLog -Tail 20) -join "`n" } else { '' }
                    throw "cloudflared exited unexpectedly (code $($tunnelProc.ExitCode)).`n$errTail"
                }
                foreach ($logFile in @($errLog, $outLog)) {
                    if (Test-Path -LiteralPath $logFile) {
                        $text = Get-Content -LiteralPath $logFile -Raw -ErrorAction SilentlyContinue
                        if ($text -match 'https://[a-z0-9-]+\.trycloudflare\.com') {
                            $matchedUrl = $Matches[0]
                            break
                        }
                    }
                }
                if ($matchedUrl) { break }
                Start-Sleep -Milliseconds 300
            }
            if (-not $matchedUrl) {
                throw "Timed out waiting for Cloudflare Quick Tunnel URL. Check $errLog"
            }
            $publicBaseUrl = $matchedUrl
        }
    }
    elseif ($Tunnel -eq 'tailscale') {
        Ensure-CliInstalled -CommandName 'tailscale' -WingetId 'Tailscale.Tailscale' -DisplayName 'Tailscale'
        $tsJson = & tailscale status --json
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to query 'tailscale status --json'. Ensure Tailscale is signed in."
        }
        $tsStatus = $tsJson | ConvertFrom-Json
        $dnsName = [string]$tsStatus.Self.DNSName
        if ([string]::IsNullOrWhiteSpace($dnsName)) {
            throw "Could not determine Tailscale MagicDNS hostname. Ensure MagicDNS and Funnel are enabled in your tailnet."
        }
        $dnsName = $dnsName.TrimEnd('.')
        Write-Host "Enabling Tailscale Funnel on https://$dnsName -> http://127.0.0.1:$Port ..." -ForegroundColor Gray
        & tailscale funnel --bg $Port
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to start Tailscale Funnel on port $Port."
        }
        $tailscaleStarted = $true
        $publicBaseUrl = "https://$dnsName"
    }
    else {
        Write-Host "Running without external tunnel (-Tunnel none)." -ForegroundColor Yellow
        if (-not [string]::IsNullOrWhiteSpace($env:PUBLIC_BASE_URL)) {
            $publicBaseUrl = $env:PUBLIC_BASE_URL.Trim().TrimEnd('/')
        }
    }

    # 7. Start local MCP HTTP bridge server
    $bootId = [guid]::NewGuid().ToString('N')
    $env:MCP_PORT = [string]$Port
    $env:PUBLIC_BASE_URL = $publicBaseUrl
    $env:AGCU_PERMISSION_MODE = 'standalone'
    $env:MCP_BOOT_ID = $bootId

    Write-Host "Starting MCP HTTP Bridge on http://127.0.0.1:$Port/mcp ..." -ForegroundColor Gray
    $nodeProc = Start-Process -FilePath 'node' `
        -ArgumentList @((Join-Path $BridgeDir 'src\server.mjs')) `
        -WorkingDirectory $RepoRoot `
        -NoNewWindow -PassThru

    $healthDeadline = (Get-Date).AddSeconds(15)
    $healthy = $false
    while ((Get-Date) -lt $healthDeadline) {
        if ($nodeProc.HasExited) {
            throw "MCP bridge server exited prematurely with code $($nodeProc.ExitCode)."
        }
        try {
            $resp = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2
            if ($resp.ok -eq $true -and $resp.boot_id -eq $bootId) {
                $healthy = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    if (-not $healthy) {
        throw "MCP bridge failed health check at $healthUrl (or another process owns port $Port)."
    }

    # 8. Print clear setup banner
    Write-Host ""
    Write-Host "==================================================================" -ForegroundColor Green
    Write-Host "  GEMINI DESKTOP MCP BRIDGE IS READY" -ForegroundColor Green
    Write-Host "==================================================================" -ForegroundColor Green
    Write-Host ""
    if (-not [string]::IsNullOrWhiteSpace($gitCommit)) {
        Write-Host "  Bridge Build:          $gitCommit" -ForegroundColor Gray
    }
    Write-Host "  MCP Server URL:        $publicBaseUrl/mcp" -ForegroundColor White
    Write-Host "  Owner Pairing Code:    $($creds.ownerPairingCode)" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  If Gemini asks under 'Advanced features -> Show more':" -ForegroundColor Gray
    Write-Host "    OAuth Client ID:     $($creds.oauthClientId)" -ForegroundColor White
    Write-Host "    OAuth Client Secret: $($creds.oauthClientSecret)" -ForegroundColor White
    Write-Host ""
    Write-Host "  For Gemini CLI / MCP Inspector (Bearer auth):" -ForegroundColor Gray
    Write-Host "    Bearer Token:        $($creds.bearerToken)" -ForegroundColor White
    Write-Host ""
    Write-Host "  Safety Controls Active:" -ForegroundColor Cyan
    Write-Host "    - Per-app local approval cards before touching any window" -ForegroundColor Gray
    Write-Host "    - Terminals & code editors are strictly click-only" -ForegroundColor Gray
    Write-Host "    - Press Esc (or Ctrl+Alt+F12) anytime to stop immediately" -ForegroundColor Gray
    Write-Host "    - Press Ctrl+C in this window to stop the bridge and tunnel" -ForegroundColor Gray
    Write-Host "==================================================================" -ForegroundColor Green
    Write-Host ""

    Wait-Process -Id $nodeProc.Id
}
finally {
    Write-Host ""
    Write-Host "Shutting down MCP bridge and tunnel..." -ForegroundColor Gray
    if ($nodeProc -and -not $nodeProc.HasExited) {
        $null = $nodeProc.WaitForExit(3000)
        if (-not $nodeProc.HasExited) {
            Stop-Process -Id $nodeProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    if ($tunnelProc -and -not $tunnelProc.HasExited) {
        Stop-Process -Id $tunnelProc.Id -Force -ErrorAction SilentlyContinue
    }
    if ($tailscaleStarted) {
        try {
            & tailscale funnel --bg $Port off | Out-Null
        } catch {}
    }
}
