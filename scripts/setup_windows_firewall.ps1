# ==============================================================================
# scripts/setup_windows_firewall.ps1
# Configure Windows Firewall to allow Wazuh & NIDS Webhook traffic on TCP 5000
# and Host-Only ICMPv4 ping from 192.168.56.0/24.
# Run in Windows PowerShell as Administrator:
#   powershell -ExecutionPolicy Bypass -File scripts\setup_windows_firewall.ps1
# ==============================================================================

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "[-] Please run PowerShell as Administrator to configure Windows Firewall."
    exit 1
}

$ruleName = "AI-SOC-Wazuh-Webhook"
$icmpRuleName = "AI-SOC-HostOnly-ICMP"
$port = 5000
$allowedSubnet = "192.168.56.0/24"
$remoteAddresses = @($allowedSubnet, "127.0.0.1")

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "  SENTINELXDR - WINDOWS FIREWALL SETUP FOR WEBHOOK (TCP PORT $port)" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan

$existingRule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue

if ($existingRule) {
    Write-Host "[*] Rule '$ruleName' already exists. Updating..." -ForegroundColor Yellow
    Set-NetFirewallRule -DisplayName $ruleName -Enabled True -Direction Inbound -Protocol TCP -LocalPort $port -RemoteAddress $remoteAddresses -Profile Any -Action Allow
} else {
    Write-Host "[*] Creating new rule '$ruleName' for $allowedSubnet..." -ForegroundColor Green
    New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $port -RemoteAddress $remoteAddresses -Profile Any -Action Allow | Out-Null
}

Write-Host "[+] Allowed Inbound TCP Port $port from $allowedSubnet and 127.0.0.1 (Profile: Any)!" -ForegroundColor Green

$existingIcmp = Get-NetFirewallRule -DisplayName $icmpRuleName -ErrorAction SilentlyContinue
if ($existingIcmp) {
    Write-Host "[*] Rule '$icmpRuleName' already exists. Updating..." -ForegroundColor Yellow
    Set-NetFirewallRule -DisplayName $icmpRuleName -Enabled True -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -RemoteAddress @($allowedSubnet) -Profile Any -Action Allow
} else {
    Write-Host "[*] Creating ICMPv4 rule '$icmpRuleName' for Host-Only ping..." -ForegroundColor Green
    New-NetFirewallRule -DisplayName $icmpRuleName -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -RemoteAddress @($allowedSubnet) -Profile Any -Action Allow | Out-Null
}

Write-Host "[+] Allowed Inbound ICMPv4 Echo Request from $allowedSubnet (Host-Only Network)!" -ForegroundColor Green
Write-Host "==============================================================================" -ForegroundColor Cyan
