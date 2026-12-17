[CmdletBinding()]
param(
    [ValidateSet('cloudflared', 'tailscale', 'none')]
    [string]$Tunnel = 'cloudflared',

    [ValidateRange(1, 65535)]
    [int]$Port = 3847
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$StartScript = Join-Path $RepoRoot 'start-gemini-pc-bridge.ps1'

if (-not (Test-Path -LiteralPath $StartScript)) {
    throw "Could not find $StartScript"
}

$DesktopDir = [Environment]::GetFolderPath('Desktop')
$ShortcutPath = Join-Path $DesktopDir 'Start Gemini PC Bridge.lnk'

$PowerShellExe = Join-Path $PSHome 'powershell.exe'
if (-not (Test-Path -LiteralPath $PowerShellExe)) {
    $PowerShellExe = 'powershell.exe'
}

$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = $PowerShellExe
$Shortcut.Arguments = "-NoExit -ExecutionPolicy Bypass -File `"$StartScript`" -Tunnel $Tunnel -Port $Port"
$Shortcut.WorkingDirectory = $RepoRoot
$Shortcut.Description = 'Launch the Antigravity Computer Use Gemini MCP Bridge and HTTPS tunnel on your interactive desktop'
$Shortcut.Save()

Write-Host ""
Write-Host "Desktop shortcut created:" -ForegroundColor Green
Write-Host "  $ShortcutPath" -ForegroundColor White
Write-Host ""
Write-Host "Double-click 'Start Gemini PC Bridge' on your desktop anytime you want Gemini to control your PC." -ForegroundColor Gray
Write-Host "Running directly on your interactive desktop ensures AxonHost.exe approval cards and Esc stop work properly." -ForegroundColor Gray
