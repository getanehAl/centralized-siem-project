<#
 Installs the Splunk Universal Forwarder on the Windows Server (domain controller) and applies the lab config.
 Run in an elevated PowerShell:
   .\install_splunk_uf.ps1 -MsiPath C:\Temp\splunkforwarder-...-windows-x64.msi
 You will be asked for a password for the forwarder's local admin account (min. 8 characters; keep it out of git).
#>
param(
  [Parameter(Mandatory = $true)][string]$MsiPath,
  [string]$Indexer = "10.1.1.101:9997",
  [string]$ConfigDir = (Join-Path $PSScriptRoot "..\..\splunk\forwarders\windows")
)
$ErrorActionPreference = "Stop"
$sec = Read-Host -AsSecureString "Forwarder admin password"
$plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))

$msiArgs = "/i `"$MsiPath`" AGREETOLICENSE=Yes RECEIVING_INDEXER=`"$Indexer`" SPLUNKUSERNAME=admin SPLUNKPASSWORD=`"$plain`" /quiet /L*v `"$env:TEMP\splunk_uf_install.log`""
Start-Process msiexec.exe -ArgumentList $msiArgs -Wait

$app = "C:\Program Files\SplunkUniversalForwarder\etc\apps\siem_uf\local"
New-Item -ItemType Directory -Force -Path $app | Out-Null
Copy-Item (Join-Path $ConfigDir "inputs.conf")  $app -Force
Copy-Item (Join-Path $ConfigDir "outputs.conf") $app -Force
Restart-Service SplunkForwarder
Get-Service SplunkForwarder | Format-Table Name, Status
Write-Host "Check on the indexer:  index=siem_os host=$env:COMPUTERNAME | head 5"
