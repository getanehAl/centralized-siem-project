<# Demo helper (run on the DC as SIEM\Administrator): produces the Windows/AD events the dashboard and alerts use.
   4625 failed logons + 4740 lockout, 4624 success, 4720 new user, 4728/4732 group change, 5136 attribute change. Lab only. #>
Import-Module ActiveDirectory
$stamp = Get-Date -Format "HHmmss"
Write-Host "1) failed logons for alice (4625), then lockout (4740)"
1..6 | ForEach-Object { cmd /c "net use \\127.0.0.1\IPC$ /user:SIEM\alice WrongPass!$_ >nul 2>&1" }
cmd /c "net use \\127.0.0.1\IPC$ /delete >nul 2>&1"
Write-Host "2) directory changes: new user (4720), attribute change (5136), group membership change (4728)"
$pw = Read-Host -AsSecureString "Password for the temporary demo user"
New-ADUser -Name "demo$stamp" -SamAccountName "demo$stamp" -Path (Get-ADOrganizationalUnit -Filter 'Name -eq "LabUsers"').DistinguishedName -AccountPassword $pw -Enabled $true
Set-ADUser "demo$stamp" -Description "changed during demo $stamp"
Add-ADGroupMember -Identity "LabAdmins" -Members "demo$stamp"
Write-Host "3) clean up the group membership and unlock alice"
Remove-ADGroupMember -Identity "LabAdmins" -Members "demo$stamp" -Confirm:$false
Unlock-ADAccount -Identity alice
Write-Host "Done. In Splunk: index=siem_os sourcetype=WinEventLog | stats count by EventCode"
