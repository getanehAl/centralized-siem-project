<#
 Applies (or re-applies) the lab forwarder configuration on a Windows host where the Splunk Universal Forwarder is ALREADY installed.
 Run in an elevated PowerShell:   .\deploy_uf_config.ps1
 What it does:
   1. copies inputs.conf (relevant events only, index siem_os) and outputs.conf (indexer 10.1.1.101:9997) into the app "siem_uf"
   2. removes any WinEventLog stanzas that the MSI wizard wrote to etc\system\local\inputs.conf - those override app settings
      (system\local has the highest priority) and would send everything, unfiltered, to the "main" index
   3. restarts the forwarder
#>
param(
  [string]$ConfigDir = (Join-Path $PSScriptRoot "..\..\splunk\forwarders\windows"),
  [string]$Indexer = "10.1.1.101:9997"
)
$ErrorActionPreference = "Stop"
$sf = "C:\Program Files\SplunkUniversalForwarder"
$app = Join-Path $sf "etc\apps\siem_uf\local"
New-Item -ItemType Directory -Force -Path $app | Out-Null
Copy-Item (Join-Path $ConfigDir "inputs.conf") $app -Force
(Get-Content (Join-Path $ConfigDir "outputs.conf")) -replace '10\.1\.1\.101:9997', $Indexer | Set-Content (Join-Path $app "outputs.conf") -Encoding ascii

$sys = Join-Path $sf "etc\system\local\inputs.conf"
if ((Test-Path $sys) -and (Select-String -Path $sys -Pattern '^\s*\[WinEventLog://' -Quiet)) {
    Copy-Item $sys "$sys.bak" -Force
    $out = New-Object System.Collections.Generic.List[string]
    $skip = $false
    foreach ($l in (Get-Content $sys)) {
        if ($l -match '^\s*\[') { $skip = ($l -match '^\s*\[WinEventLog://') }
        if (-not $skip) { $out.Add($l) }
    }
    Set-Content -Path $sys -Value $out -Encoding ascii
    Write-Host "Removed wizard-created WinEventLog stanzas from $sys (backup: $sys.bak)"
}
Restart-Service SplunkForwarder
Start-Sleep -Seconds 5
Get-Service SplunkForwarder | Format-Table Name, Status -AutoSize
Write-Host "Next: .\check_forwarder.ps1"
