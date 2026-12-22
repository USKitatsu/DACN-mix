# ==============================================================================
# scripts/deploy_to_ubuntu.ps1
# Push scripts, TLS public cert, SSH public key, NIDS engine, and Webhook token
# from Windows Coordinator (.env) to Ubuntu-SentinelXDR clone, then run install.
# Usage (normal PowerShell from DACN-mix root):
#   powershell -ExecutionPolicy Bypass -File scripts\deploy_to_ubuntu.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\deploy_to_ubuntu.ps1 -UbuntuUser thang
# ==============================================================================

param(
    [string]$UbuntuUser = "thang"
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$EnvPath = Join-Path $RepoRoot ".env"

if (-not (Test-Path $EnvPath)) {
    throw "Missing .env file at $EnvPath."
}

$EnvMap = @{}
foreach ($line in Get-Content $EnvPath -Encoding UTF8) {
    $trimmed = $line.Trim()
    if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
    $idx = $trimmed.IndexOf("=")
    if ($idx -lt 1) { continue }
    $k = $trimmed.Substring(0, $idx).Trim()
    $v = $trimmed.Substring($idx + 1).Trim()
    $EnvMap[$k] = $v
}

$SshHost = if ($EnvMap.ContainsKey("SSH_HOST")) { $EnvMap["SSH_HOST"] } else { "192.168.56.20" }
$WebhookHost = if ($EnvMap.ContainsKey("WEBHOOK_HOST")) { $EnvMap["WEBHOOK_HOST"] } else { "192.168.56.1" }
$WebhookPort = if ($EnvMap.ContainsKey("WEBHOOK_PORT")) { $EnvMap["WEBHOOK_PORT"] } else { "5000" }
$WebhookToken = if ($EnvMap.ContainsKey("WEBHOOK_AUTH_TOKEN")) { $EnvMap["WEBHOOK_AUTH_TOKEN"] } else { "" }
$KnownHostsRel = if ($EnvMap.ContainsKey("SSH_KNOWN_HOSTS")) { $EnvMap["SSH_KNOWN_HOSTS"] } else { "certs/known_hosts" }
$KnownHostsPath = if ([System.IO.Path]::IsPathRooted($KnownHostsRel)) { $KnownHostsRel } else { Join-Path $RepoRoot $KnownHostsRel }

if (-not $WebhookToken) {
    throw "WEBHOOK_AUTH_TOKEN is empty in .env."
}

$CertPath = Join-Path $RepoRoot "certs\webhook_cert.pem"
$PubKeyPath = Join-Path $RepoRoot "certs\soc_agent_key.pub"
if (-not (Test-Path $CertPath) -or -not (Test-Path $PubKeyPath)) {
    throw "Missing certs\webhook_cert.pem or certs\soc_agent_key.pub."
}

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "  SENTINELXDR - DEPLOY TO UBUNTU-SENTINELXDR ($UbuntuUser@$SshHost)" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan

# 1. Check SSH port 22 connectivity
Write-Host "[*] 1/4. Checking TCP port 22 on $SshHost..." -ForegroundColor Cyan
$tcp = Test-NetConnection -ComputerName $SshHost -Port 22 -WarningAction SilentlyContinue
if (-not $tcp.TcpTestSucceeded) {
    Write-Host "[-] Cannot reach ${SshHost}:22. Please run these commands on Ubuntu-SentinelXDR first:" -ForegroundColor Yellow
    Write-Host "    sudo apt update && sudo apt install -y openssh-server"
    Write-Host "    sudo systemctl enable --now ssh && sudo ufw allow 22/tcp"
    exit 1
}
Write-Host "[+] Port 22 is open on $SshHost." -ForegroundColor Green

# 2. Pin SSH host key (ASCII, no BOM) into certs\known_hosts
Write-Host "[*] 2/4. Pinning SSH host key into $KnownHostsPath..." -ForegroundColor Cyan
$knownDir = Split-Path -Parent $KnownHostsPath
if (-not (Test-Path $knownDir)) {
    New-Item -ItemType Directory -Force -Path $knownDir | Out-Null
}
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$scanLines = @()
try {
    foreach ($kt in @("ed25519", "rsa")) {
        $rawOut = @(& ssh-keyscan -T 5 -t $kt $SshHost 2>$null)
        foreach ($ln in $rawOut) {
            if ($ln -and ($ln -is [string])) {
                $t = $ln.Trim()
                if ($t -and -not $t.StartsWith("#")) {
                    $scanLines += $t
                }
            }
        }
    }
    if ($scanLines.Count -eq 0) {
        $VenvPyScan = Join-Path $RepoRoot ".venv\Scripts\python.exe"
        $pyOut = @(& $VenvPyScan -c "import paramiko, sys; h = sys.argv[1]; t = paramiko.Transport((h, 22)); t.connect(); k = t.get_remote_server_key(); print(f'{h} {k.get_name()} {k.get_base64()}'); t.close()" $SshHost 2>$null)
        foreach ($ln in $pyOut) {
            if ($ln -and ($ln -is [string]) -and $ln.Trim().StartsWith($SshHost)) {
                $scanLines += $ln.Trim()
            }
        }
    }
}
finally {
    $ErrorActionPreference = $prevEap
}
if (-not $scanLines -or $scanLines.Count -eq 0) {
    throw "Could not retrieve SSH host key from $SshHost."
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($KnownHostsPath, (($scanLines -join "`n") + "`n"), $utf8NoBom)
Write-Host "[+] Host key pinned cleanly ($($scanLines.Count) key(s), ASCII UTF-8 no BOM)." -ForegroundColor Green

# 3. Stage temporary bundle with LF line endings for shell scripts
Write-Host "[*] 3/4. Staging deployment bundle and copying via SCP..." -ForegroundColor Cyan
$BundleDir = Join-Path $env:TEMP ("sentinelxdr_bundle_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $BundleDir | Out-Null

try {
    foreach ($shName in @("install_ubuntu_sentinelxdr.sh", "setup_lab_guardrails.sh", "setup_wazuh_integration.sh")) {
        $src = Join-Path $RepoRoot ("scripts\" + $shName)
        $dst = Join-Path $BundleDir $shName
        $content = [System.IO.File]::ReadAllText($src, $utf8NoBom).Replace("`r`n", "`n").Replace("`r", "`n")
        [System.IO.File]::WriteAllText($dst, $content, $utf8NoBom)
    }

    Copy-Item -Path $CertPath -Destination (Join-Path $BundleDir "webhook_cert.pem") -Force
    Copy-Item -Path $PubKeyPath -Destination (Join-Path $BundleDir "soc_agent_key.pub") -Force
    [System.IO.File]::WriteAllText((Join-Path $BundleDir ".webhook_token"), $WebhookToken, $utf8NoBom)

    # Copy minimal nids/ runtime package (exclude sample_data & __pycache__)
    $NidsDst = Join-Path $BundleDir "nids"
    $NidsModelDst = Join-Path $NidsDst "models\rt_iot2022"
    New-Item -ItemType Directory -Force -Path $NidsModelDst | Out-Null
    foreach ($pyName in @("__init__.py", "engine.py", "flow_extractor.py", "soc_bridge.py")) {
        Copy-Item -Path (Join-Path $RepoRoot ("nids\" + $pyName)) -Destination (Join-Path $NidsDst $pyName) -Force
    }
    Copy-Item -Path (Join-Path $RepoRoot "nids\models\rt_iot2022\*") -Destination $NidsModelDst -Recurse -Force

    # Prepare clean remote target and SCP
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & ssh -o "UserKnownHostsFile=$KnownHostsPath" -o "StrictHostKeyChecking=yes" "${UbuntuUser}@${SshHost}" "rm -rf /tmp/sentinelxdr_bundle && mkdir -p /tmp/sentinelxdr_bundle"
        $rc = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($rc -ne 0) { throw "SSH mkdir failed (exit $rc)." }

    $bundleItems = @(Get-ChildItem -Path $BundleDir -Force | ForEach-Object { $_.FullName })
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & scp -r -o "UserKnownHostsFile=$KnownHostsPath" -o "StrictHostKeyChecking=yes" $bundleItems "${UbuntuUser}@${SshHost}:/tmp/sentinelxdr_bundle/"
        $rc = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($rc -ne 0) { throw "SCP upload failed (exit $rc)." }

    Write-Host "[*] 4/4. Running remote installer (enter sudo password for '$UbuntuUser' if prompted)..." -ForegroundColor Cyan
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & ssh -t -o "UserKnownHostsFile=$KnownHostsPath" -o "StrictHostKeyChecking=yes" "${UbuntuUser}@${SshHost}" "sudo bash /tmp/sentinelxdr_bundle/install_ubuntu_sentinelxdr.sh $WebhookHost $WebhookPort /tmp/sentinelxdr_bundle"
        $rc = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($rc -ne 0) { throw "Remote installer exited with code $rc." }
}
finally {
    if (Test-Path $BundleDir) {
        Remove-Item -Path $BundleDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "[*] Verifying passwordless SSH Forensics (agent_soc -> $SshHost)..." -ForegroundColor Cyan
$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
Push-Location $RepoRoot
try {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $VenvPy -c "from telemetry.read_logs import run_fixed_command; out, err = run_fixed_command('sudo -n /usr/sbin/ufw status'); print(out.strip()); print('ERR:', err.strip()) if err.strip() else None"
        $rc = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($rc -ne 0) { throw "SSH verification failed (exit $rc)." }
}
finally {
    Pop-Location
}

Write-Host "==============================================================================" -ForegroundColor Green
Write-Host "  DEPLOY COMPLETE! Ubuntu-SentinelXDR is ready for Live Lab." -ForegroundColor Green
Write-Host "==============================================================================" -ForegroundColor Green
