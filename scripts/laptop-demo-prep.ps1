<#
.SYNOPSIS
    Prepare the presenter laptop for the WAF demo: stay on WAF-Lab-Net and
    copy the current mTLS client certificate from the Pi.

.DESCRIPTION
    Windows drops WAF-Lab-Net (it has no internet) and jumps back to your home
    Wi-Fi, which kills SSH sessions and tunnels. This script:
      1. Sets your home Wi-Fi profile to manual connect (so Windows stops
         switching to it) and joins WAF-Lab-Net.
      2. Copies client.crt, client.key and rootCA.crt from the Pi with ONE
         SSH password prompt (setup.sh regenerates them on every run).
      3. Checks that the certificate matches the key and is signed by the CA.
      4. Copies mtls-demo.py + purple-team-suite.py into waf-lab\scripts and
         runs the mTLS check (expect 403 without cert, 200 with it).

    -SkipCerts skips steps 2-3 (certs only change when the Pi runs setup.sh).
    -Restore undoes step 1 and rejoins your home Wi-Fi.

.EXAMPLE
    .\scripts\laptop-demo-prep.ps1 -HomeWifi "Verizon_3L337"
    .\scripts\laptop-demo-prep.ps1 -HomeWifi "Verizon_3L337" -SkipCerts
    .\scripts\laptop-demo-prep.ps1 -HomeWifi "Verizon_3L337" -Restore
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$HomeWifi,
    [string]$LabWifi = 'WAF-Lab-Net',
    [string]$PiHost = 'pi5@192.168.50.1',
    [string]$RemoteCertDir = '~/Web-App-Firewall-Project/waf/certs',
    [string]$CertDir = 'C:\Users\joell\waf-lab\waf\certs',
    [switch]$SkipCerts,
    [switch]$Restore
)

$ErrorActionPreference = 'Stop'
$CertFiles = 'client.crt', 'client.key', 'rootCA.crt'

function Connect-Wifi([string]$Name) {
    netsh wlan connect name="$Name" | Out-Null
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Seconds 2
        if ((netsh wlan show interfaces) -match "^\s+Profile\s+:\s+$([regex]::Escape($Name))\s*$") { return $true }
    }
    return $false
}

function Find-OpenSsl {
    $cmd = Get-Command openssl -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in 'C:\Program Files\Git\usr\bin\openssl.exe', 'C:\Program Files\Git\mingw64\bin\openssl.exe') {
        if (Test-Path $p) { return $p }
    }
    return $null
}

if ($Restore) {
    netsh wlan set profileparameter name="$HomeWifi" connectionmode=auto | Out-Null
    if (Connect-Wifi $HomeWifi) { Write-Host "Back on '$HomeWifi' (auto-connect restored)." -ForegroundColor Green }
    else { Write-Warning "Auto-connect restored, but could not join '$HomeWifi' yet." }
    return
}

# --- 1. Pin the laptop to the lab hotspot ------------------------------------
Write-Host "[1/4] Joining $LabWifi and stopping auto-switch to '$HomeWifi'..." -ForegroundColor Cyan
netsh wlan set profileparameter name="$HomeWifi" connectionmode=manual | Out-Null
netsh wlan set profileparameter name="$LabWifi" connectionmode=auto | Out-Null
if (-not (Connect-Wifi $LabWifi)) { throw "Could not join $LabWifi. Is the Pi powered on and the hotspot up?" }
if (-not (Test-Connection 192.168.50.1 -Count 2 -Quiet)) { throw "Joined $LabWifi but the Pi (192.168.50.1) does not answer ping." }
$ip = (Get-NetIPAddress -InterfaceAlias 'Wi-Fi' -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress
Write-Host "  On $LabWifi as $ip (this must match UBA_EXEMPT_IPS in the Pi's .env)" -ForegroundColor Green

if ($SkipCerts) {
    Write-Host '[2-3/4] Skipping certificate copy (-SkipCerts).' -ForegroundColor Cyan
} else {
# --- 2. Copy the certificates (one password prompt) --------------------------
Write-Host "[2/4] Copying certificates from the Pi (enter the Pi password once)..." -ForegroundColor Cyan
$remote = "cd $RemoteCertDir && for f in $($CertFiles -join ' '); do echo ==FILE `$f; cat `$f; done"
$lines = & ssh $PiHost $remote
if ($LASTEXITCODE -ne 0) { throw "ssh failed (exit $LASTEXITCODE)." }

$files = @{}
$current = $null
foreach ($line in $lines) {
    if ($line -match '^==FILE (\S+)$') { $current = $Matches[1]; $files[$current] = New-Object System.Collections.Generic.List[string]; continue }
    if ($current) { $files[$current].Add($line) }
}
New-Item -ItemType Directory -Force -Path $CertDir | Out-Null
foreach ($f in $CertFiles) {
    if (-not $files.ContainsKey($f) -or ($files[$f] -join "`n") -notmatch '-----BEGIN') { throw "Did not receive a valid $f from the Pi." }
    # PEM is plain ASCII; write with LF endings and no BOM so openssl/Python read it cleanly.
    [IO.File]::WriteAllText((Join-Path $CertDir $f), (($files[$f] -join "`n") + "`n"), (New-Object Text.ASCIIEncoding))
    Write-Host "  wrote $(Join-Path $CertDir $f)"
}

# --- 3. Verify the pair -------------------------------------------------------
Write-Host '[3/4] Verifying certificate, key and CA...' -ForegroundColor Cyan
$openssl = Find-OpenSsl
if (-not $openssl) {
    Write-Warning 'openssl not found; skipped verification; the mTLS check below still tests the pair.'
} else {
    $crt = Join-Path $CertDir 'client.crt'; $key = Join-Path $CertDir 'client.key'; $ca = Join-Path $CertDir 'rootCA.crt'
    $crtPub = (& $openssl x509 -noout -pubkey -in $crt) -join "`n"
    $keyPub = (& $openssl pkey -pubout -in $key) -join "`n"
    if ($crtPub -ne $keyPub) { throw 'client.crt does not match client.key. Re-run this script.' }
    $verify = (& $openssl verify -CAfile $ca $crt) -join ' '
    if ($verify -notmatch ': OK') { throw "client.crt is not signed by rootCA.crt: $verify" }
    Write-Host '  client.crt matches client.key and is signed by rootCA.crt' -ForegroundColor Green
}
}

# --- 4. Copy the demo scripts and test mTLS ----------------------------------
# Windows curl.exe (Schannel) fails nginx's client-certificate handshake
# (SEC_E_INTERNAL_ERROR), so the mTLS step uses Python/OpenSSL instead.
Write-Host '[4/4] Copying demo scripts and testing mTLS...' -ForegroundColor Cyan
$labScripts = Join-Path (Split-Path (Split-Path $CertDir -Parent) -Parent) 'scripts'
New-Item -ItemType Directory -Force -Path $labScripts | Out-Null
foreach ($s in 'mtls-demo.py', 'purple-team-suite.py') {
    Copy-Item (Join-Path $PSScriptRoot $s) (Join-Path $labScripts $s) -Force
}
Write-Host "  copied mtls-demo.py and purple-team-suite.py to $labScripts"
& python (Join-Path $labScripts 'mtls-demo.py') --certs $CertDir
if ($LASTEXITCODE -ne 0) { Write-Warning 'mTLS check did not return 403 / 200. See the output above.' }

Write-Host "`nReady. Next, in a window you keep open:" -ForegroundColor Green
Write-Host "  ssh -L 8443:localhost:8443 $PiHost"
Write-Host "When done: .\scripts\laptop-demo-prep.ps1 -HomeWifi `"$HomeWifi`" -Restore"
