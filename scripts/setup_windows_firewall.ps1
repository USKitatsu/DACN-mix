# ==============================================================================
# scripts/setup_windows_firewall.ps1
# Configure Windows Firewall to allow Wazuh & NIDS Webhook traffic on TCP 5000.
# Run in Windows PowerShell as Administrator:
#   powershell -ExecutionPolicy Bypass -File scripts\setup_windows_firewall.ps1
# ==============================================================================

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "[-] Please run PowerShell as Administrator to configure Windows Firewall."
    exit 1
}

$ruleName = "AI-SOC-Wazuh-Webhook"
$port = 5000
$allowedSubnet = "192.168.56.0/24"

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "  SENTINELXDR - WINDOWS FIREWALL SETUP FOR WEBHOOK (TCP PORT $port)" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan

$existingRule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue

if ($existingRule) {
    Write-Host "[*] Rule '$ruleName' already exists. Updating..." -ForegroundColor Yellow
    Set-NetFirewallRule -DisplayName $ruleName -Enabled True -Direction Inbound -Protocol TCP -LocalPort $port -RemoteAddress "$allowedSubnet,127.0.0.1" -Action Allow
} else {
    Write-Host "[*] Creating new rule '$ruleName' for $allowedSubnet..." -ForegroundColor Green
    New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $port -RemoteAddress "$allowedSubnet,127.0.0.1" -Action Allow | Out-Null
}

Write-Host "[+] Allowed Inbound TCP Port $port from $allowedSubnet and 127.0.0.1 (Host-Only Network)!" -ForegroundColor Green
Write-Host "==============================================================================" -ForegroundColor Cyan
