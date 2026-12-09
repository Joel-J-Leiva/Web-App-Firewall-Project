<#
.SYNOPSIS
    Share this Windows laptop's Wi-Fi internet with the Raspberry Pi over an
    Ethernet cable (for git pull), and switch back to the lab afterwards.

.DESCRIPTION
    Share mode:
      - Optionally joins an internet Wi-Fi profile (-InternetWifi).
      - Turns on Windows Internet Connection Sharing (ICS) from the internet
        adapter to the Ethernet adapter. Windows puts Ethernet at 192.168.137.1.
      - Adds 10.0.0.3/24 to the Ethernet adapter as well, so you can SSH to the
        Pi at 10.0.0.1 before the Pi side is switched. This path also works
        while your Wi-Fi IP is in the Pi's nftables blackhole set.
      - Probes the Pi at 192.168.137.50 and 10.0.0.1 and prints the SSH command.
    Off mode:
      - Turns off ICS, returns Ethernet to DHCP and rejoins the lab Wi-Fi.

    Pi side: network/pi-ethernet-uplink.sh (run with sudo).

.EXAMPLE
    # PowerShell as Administrator, cable: Pi eth0 -> laptop Ethernet
    .\network\laptop-ethernet-share.ps1 -InternetWifi "HomeWiFi"
    ssh pi5@10.0.0.1
    sudo ./network/pi-ethernet-uplink.sh pull
    .\network\laptop-ethernet-share.ps1 -Mode Off
#>
[CmdletBinding()]
param(
    [ValidateSet('Share', 'Off', 'Status')]
    [string]$Mode = 'Share',
    # Ethernet adapter name (Get-NetAdapter). Auto-detected when omitted.
    [string]$EthernetAdapter,
    # Adapter that has internet. Defaults to the first Wi-Fi adapter.
    [string]$InternetAdapter,
    # Saved Wi-Fi profile with internet to join before sharing (netsh wlan show profiles).
    [string]$InternetWifi,
    # Lab Wi-Fi profile to rejoin in Off mode.
    [string]$LabWifi = 'WAF-Lab-Net'
)

$ErrorActionPreference = 'Stop'

$IcsHostIp   = '192.168.137.1'
$PiUplinkIp  = '192.168.137.50'
$LabSideIp   = '10.0.0.3'
$PiLabIp     = '10.0.0.1'

function Assert-Admin {
    $id = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this from PowerShell opened with "Run as administrator".'
    }
}

function Get-EthernetAdapter {
    if ($EthernetAdapter) { return Get-NetAdapter -Name $EthernetAdapter }
    $wired = @(Get-NetAdapter -Physical | Where-Object { $_.MediaType -eq '802.3' -and $_.InterfaceDescription -notmatch 'Virtual|Hyper-V|VPN' })
    if ($wired.Count -eq 0) { throw 'No physical Ethernet adapter found (USB-Ethernet dongle plugged in?). Pass -EthernetAdapter.' }
    $up = @($wired | Where-Object Status -eq 'Up')
    if ($up.Count -gt 0) { return $up[0] }
    Write-Warning "Ethernet '$($wired[0].Name)' has no link yet. Check the cable to the Pi."
    return $wired[0]
}

function Get-InternetAdapter {
    if ($InternetAdapter) { return Get-NetAdapter -Name $InternetAdapter }
    $wifi = @(Get-NetAdapter -Physical | Where-Object { $_.MediaType -eq 'Native 802.11' -or $_.PhysicalMediaType -match '802.11' })
    if ($wifi.Count -eq 0) { throw 'No Wi-Fi adapter found. Pass -InternetAdapter.' }
    return $wifi[0]
}

function Get-IcsConnections {
    $share = New-Object -ComObject HNetCfg.HNetShare
    foreach ($conn in $share.EnumEveryConnection) {
        [pscustomobject]@{
            Name   = $share.NetConnectionProps.Invoke($conn).Name
            Config = $share.INetSharingConfigurationForINetConnection.Invoke($conn)
        }
    }
}

function Disable-AllIcs {
    foreach ($c in Get-IcsConnections) {
        if ($c.Config.SharingEnabled) { $c.Config.DisableSharing() }
    }
}

function Wait-WifiConnected([string]$WifiName) {
    netsh wlan connect name="$WifiName" | Out-Null
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Seconds 2
        if ((netsh wlan show interfaces) -match "^\s+Profile\s+:\s+$([regex]::Escape($WifiName))\s*$") { return $true }
    }
    return $false
}

function Test-Host([string]$Ip) {
    Test-Connection -ComputerName $Ip -Count 1 -Quiet -ErrorAction SilentlyContinue
}

function Show-Status {
    $eth = Get-EthernetAdapter
    Write-Host "Ethernet adapter: $($eth.Name) ($($eth.Status))" -ForegroundColor Cyan
    Get-NetIPAddress -InterfaceIndex $eth.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Host "  $($_.IPAddress)/$($_.PrefixLength)" }
    $shared = @(Get-IcsConnections | Where-Object { $_.Config.SharingEnabled } | ForEach-Object { $_.Name })
    Write-Host "ICS enabled on: $(if ($shared.Count) { $shared -join ', ' } else { 'nothing' })" -ForegroundColor Cyan
    foreach ($ip in $PiUplinkIp, $PiLabIp) {
        $state = if (Test-Host $ip) { 'reachable' } else { 'no reply' }
        Write-Host "  Pi at ${ip}: $state"
    }
}

Assert-Admin

switch ($Mode) {
    'Status' { Show-Status }

    'Share' {
        $eth  = Get-EthernetAdapter
        $inet = Get-InternetAdapter

        if ($InternetWifi) {
            Write-Host "Joining internet Wi-Fi '$InternetWifi'..." -ForegroundColor Cyan
            if (-not (Wait-WifiConnected $InternetWifi)) { throw "Could not join Wi-Fi profile '$InternetWifi'." }
        }
        if (-not (Test-Host '1.1.1.1')) {
            Write-Warning "No internet on this laptop. The Wi-Fi is probably still on $LabWifi. Re-run with -InternetWifi <profile>."
        }

        Write-Host "Sharing '$($inet.Name)' -> '$($eth.Name)' with ICS..." -ForegroundColor Cyan
        Disable-AllIcs   # ICS allows only one public/private pair at a time
        $conns = @(Get-IcsConnections)
        $pub  = $conns | Where-Object Name -eq $inet.Name
        $priv = $conns | Where-Object Name -eq $eth.Name
        if (-not $pub -or -not $priv) { throw 'ICS could not find one of the adapters. Pass -EthernetAdapter / -InternetAdapter.' }
        $pub.Config.EnableSharing(0)    # 0 = public (internet side)
        $priv.Config.EnableSharing(1)   # 1 = private (Pi side) -> 192.168.137.1
        Start-Sleep -Seconds 3

        # Second address on the same cable so the Pi's lab IP (10.0.0.1) is reachable too.
        if (-not (Get-NetIPAddress -InterfaceIndex $eth.ifIndex -IPAddress $LabSideIp -ErrorAction SilentlyContinue)) {
            New-NetIPAddress -InterfaceIndex $eth.ifIndex -IPAddress $LabSideIp -PrefixLength 24 -SkipAsSource $true | Out-Null
        }

        Write-Host "Laptop Ethernet: $IcsHostIp (ICS) and $LabSideIp (lab side)" -ForegroundColor Green
        if (Test-Host $PiUplinkIp) {
            Write-Host "Pi uplink already on. Connect with:  ssh pi5@$PiUplinkIp" -ForegroundColor Green
        } elseif (Test-Host $PiLabIp) {
            Write-Host "Pi reachable on the lab address. Next:" -ForegroundColor Green
            Write-Host "  ssh pi5@$PiLabIp"
            Write-Host "  cd ~/Web-App-Firewall-Project && sudo ./network/pi-ethernet-uplink.sh pull"
        } else {
            Write-Warning "Pi not answering on $PiLabIp or $PiUplinkIp yet. Check the cable and give it a few seconds, then: .\network\laptop-ethernet-share.ps1 -Mode Status"
        }
    }

    'Off' {
        $eth = Get-EthernetAdapter
        Write-Host 'Turning off Internet Connection Sharing...' -ForegroundColor Cyan
        Disable-AllIcs
        Get-NetIPAddress -InterfaceIndex $eth.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -in $IcsHostIp, $LabSideIp } |
            Remove-NetIPAddress -Confirm:$false
        Set-NetIPInterface -InterfaceIndex $eth.ifIndex -Dhcp Enabled
        Write-Host "Ethernet '$($eth.Name)' back to DHCP." -ForegroundColor Green

        if ((netsh wlan show profiles) -match [regex]::Escape($LabWifi)) {
            Write-Host "Rejoining lab Wi-Fi '$LabWifi'..." -ForegroundColor Cyan
            if (Wait-WifiConnected $LabWifi) { Write-Host "Connected to $LabWifi." -ForegroundColor Green }
            else { Write-Warning "Could not join $LabWifi (is the Pi hotspot up?)." }
        }
    }
}
