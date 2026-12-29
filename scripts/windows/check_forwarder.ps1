<# Diagnostics for the Windows forwarder (elevated PowerShell). Paste the output if something does not arrive in Splunk. #>
$sf = "C:\Program Files\SplunkUniversalForwarder"
Write-Host "--- 1) service"
Get-Service SplunkForwarder | Format-Table Name, Status -AutoSize
Write-Host "--- 2) can this server reach the indexer receiving port?"
Test-NetConnection 10.1.1.101 -Port 9997 | Select-Object ComputerName, RemotePort, TcpTestSucceeded | Format-List
Write-Host "--- 3) effective WinEventLog settings and the file each one comes from (no duplicates from etc\system\local expected)"
& "$sf\bin\splunk.exe" btool inputs list WinEventLog --debug | Select-String -Pattern "WinEventLog://|index|blacklist|whitelist"
Write-Host "--- 4) forwarder log: connection to the indexer and errors (last lines)"
Select-String -Path "$sf\var\log\splunk\splunkd.log" -Pattern "TcpOutputProc|ERROR" | Select-Object -Last 8 | ForEach-Object { $_.Line }
Write-Host "--- 5) newest failed logons in the local Security log"
Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = 4625} -MaxEvents 3 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id | Format-Table -AutoSize
