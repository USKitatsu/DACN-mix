# ==============================================================================
# scripts/setup_final_demo_lab.ps1
# Push and run scripts/setup_final_demo_lab.sh on Ubuntu-SentinelXDR via SSH/SCP
# to set up the Final Round Demo Lab (NovaTech SME Web :8080 + user 'deploy').
#
# Usage (from DACN-mix root):
#   powershell -ExecutionPolicy Bypass -File scripts\setup_final_demo_lab.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\setup_final_demo_lab.ps1 -Cleanup
# ==============================================================================

param(
    [string]$UbuntuUser = "thang",
    [string]$DeployPassword = "",
    [switch]$Cleanup
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$EnvPath = Join-Path $RepoRoot ".env"

$SshHost = "192.168.56.20"
if (Test-Path $EnvPath) {
    foreach ($line in Get-Content $EnvPath -Encoding UTF8) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
        $idx = $trimmed.IndexOf("=")
        if ($idx -lt 1) { continue }
        $k = $trimmed.Substring(0, $idx).Trim()
        $v = $trimmed.Substring($idx + 1).Trim()
        if ($k -eq "SSH_HOST" -and $v) {
            $SshHost = $v
        }
    }
}

if (-not $Cleanup -and [string]::IsNullOrWhiteSpace($DeployPassword)) {
    $DeployPassword = "Deploy@2026"
}

$ShSrc = Join-Path $RepoRoot "scripts\setup_final_demo_lab.sh"
if (-not (Test-Path $ShSrc)) {
    throw "Missing $ShSrc"
}

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "  SENTINELXDR - FINAL DEMO LAB SETUP ($UbuntuUser@$SshHost)" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan

# 1. Check SSH port 22 reachability
Write-Host "[*] 1/4. Checking TCP port 22 on $SshHost..." -ForegroundColor Cyan
$tcp = Test-NetConnection -ComputerName $SshHost -Port 22 -WarningAction SilentlyContinue
if (-not $tcp.TcpTestSucceeded) {
    throw "Cannot reach ${SshHost}:22. Please boot Ubuntu-SentinelXDR first and verify Host-Only network."
}
Write-Host "[+] Port 22 is open on $SshHost." -ForegroundColor Green

# 2. Write LF-normalized copy into temp directory
Write-Host "[*] 2/4. Uploading LF-normalized setup_final_demo_lab.sh via SCP..." -ForegroundColor Cyan
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$TmpSh = Join-Path $env:TEMP ("setup_final_demo_lab_" + [Guid]::NewGuid().ToString("N").Substring(0, 8) + ".sh")
$RemoteSh = "/tmp/setup_final_demo_lab.sh"

try {
    $content = [System.IO.File]::ReadAllText($ShSrc, $utf8NoBom).Replace("`r`n", "`n").Replace("`r", "`n")
    [System.IO.File]::WriteAllText($TmpSh, $content, $utf8NoBom)

    & scp -o StrictHostKeyChecking=accept-new $TmpSh "${UbuntuUser}@${SshHost}:${RemoteSh}"
    if ($LASTEXITCODE -ne 0) {
        throw "SCP failed with exit code $LASTEXITCODE"
    }

    # 3. Execute script remotely with sudo and remove temporary file
    Write-Host "[*] 3/4. Running remote setup script on $SshHost..." -ForegroundColor Cyan
    if ($Cleanup) {
        $RemoteCmd = "sudo bash ${RemoteSh} --cleanup && rm -f ${RemoteSh}"
    }
    else {
        $EscPass = $DeployPassword.Replace("'", "'`"'`"'")
        $RemoteCmd = "sudo bash ${RemoteSh} '${EscPass}' && rm -f ${RemoteSh}"
    }
    & ssh -t -o StrictHostKeyChecking=accept-new "${UbuntuUser}@${SshHost}" $RemoteCmd
    if ($LASTEXITCODE -ne 0) {
        throw "Remote execution failed with exit code $LASTEXITCODE"
    }
}
finally {
    if (Test-Path $TmpSh) {
        Remove-Item -Path $TmpSh -Force -ErrorAction SilentlyContinue
    }
}

# 4. Verify HTTP /health from Windows Coordinator
if (-not $Cleanup) {
    Write-Host "[*] 4/4. Verifying http://${SshHost}:8080/health from Windows..." -ForegroundColor Cyan
    try {
        $resp = Invoke-WebRequest -Uri "http://${SshHost}:8080/health" -UseBasicParsing -TimeoutSec 5
        if ($resp.StatusCode -eq 200) {
            Write-Host "[+] Web SME Portal OK (HTTP 200): $($resp.Content)" -ForegroundColor Green
            Write-Host "    Open in browser: http://${SshHost}:8080" -ForegroundColor Green
        }
        else {
            Write-Warning "Unexpected status code: $($resp.StatusCode)"
        }
    }
    catch {
        Write-Warning "Could not reach http://${SshHost}:8080/health from Windows: $($_.Exception.Message)"
    }
}
else {
    Write-Host "[+] Cleanup complete on $SshHost." -ForegroundColor Green
}
