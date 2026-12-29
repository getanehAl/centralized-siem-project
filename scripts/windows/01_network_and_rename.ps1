<# Step 1 (elevated PowerShell on the Windows Server 2019 VM): static IP, DNS, time zone, computer name. Reboot afterwards. #>
param([string]$ComputerName = "DC01", [string]$IPAddress = "10.1.1.102", [int]$PrefixLength = 24)
$ErrorActionPreference = "Stop"
$nic = Get-NetAdapter | Where-Object Status -eq "Up" | Select-Object -First 1
Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IPAddress -PrefixLength $PrefixLength | Out-Null
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 127.0.0.1     # the DC will be its own DNS server
Set-TimeZone -Id "UTC"
Rename-Computer -NewName $ComputerName -Force
Write-Host "Done. Run: Restart-Computer   then continue with 02_promote_dc.ps1"
