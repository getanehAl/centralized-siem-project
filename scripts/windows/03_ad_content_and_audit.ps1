<# Step 3 (after the reboot, logged in as SIEM\Administrator): sample users/groups, advanced audit policy, lockout policy.
   Without the audit policy the Security log does not contain the events the SIEM needs. #>
param([string]$Domain = "siem.lab")
$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory
$base = (Get-ADDomain).DistinguishedName
$userPw = Read-Host -AsSecureString "Password for the sample lab users (meets the domain complexity rules; never committed)"

if (-not (Get-ADOrganizationalUnit -Filter 'Name -eq "LabUsers"' -ErrorAction SilentlyContinue)) {
    New-ADOrganizationalUnit -Name "LabUsers" -Path $base -ProtectedFromAccidentalDeletion $false
}
$ou = "OU=LabUsers,$base"
foreach ($u in "alice", "bob", "carol", "svc-backup") {
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$u'" -ErrorAction SilentlyContinue)) {
        New-ADUser -Name $u -SamAccountName $u -UserPrincipalName "$u@$Domain" -Path $ou -AccountPassword $userPw -Enabled $true -PasswordNeverExpires $true
    }
}
if (-not (Get-ADGroup -Filter 'Name -eq "LabAdmins"' -ErrorAction SilentlyContinue)) { New-ADGroup -Name "LabAdmins" -GroupScope Global -Path $ou }

# Advanced audit policy (Security log): logons, Kerberos, account and group management, directory changes
$subcategories = "Credential Validation", "Kerberos Authentication Service", "Kerberos Service Ticket Operations", "Logon", "Logoff",
                 "Account Lockout", "Special Logon", "User Account Management", "Security Group Management",
                 "Computer Account Management", "Directory Service Changes", "Directory Service Access", "Audit Policy Change"
foreach ($s in $subcategories) { auditpol /set /subcategory:"$s" /success:enable /failure:enable | Out-Null }
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v SCENoApplyLegacyAuditPolicy /t REG_DWORD /d 1 /f | Out-Null

# Event 5136 (directory object modified) also needs an auditing entry (SACL) on the objects: audit writes under LabUsers
$acl = Get-Acl "AD:\$ou"
$everyone = New-Object System.Security.Principal.NTAccount("Everyone")
$rule = New-Object System.DirectoryServices.ActiveDirectoryAuditRule($everyone,
        [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty,
        [System.Security.AccessControl.AuditFlags]::Success,
        [Guid]::Empty,
        [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents)
$acl.AddAuditRule($rule)
Set-Acl "AD:\$ou" $acl

# Lockout after 5 bad passwords (produces event 4740 during the demo)
Set-ADDefaultDomainPasswordPolicy -Identity $Domain -LockoutThreshold 5 -LockoutDuration 00:05:00 -LockoutObservationWindow 00:05:00
gpupdate /force | Out-Null
Write-Host "Done. Users: alice, bob, carol, svc-backup (OU LabUsers), group LabAdmins. Next: install the Splunk forwarder (install_splunk_uf.ps1)."
