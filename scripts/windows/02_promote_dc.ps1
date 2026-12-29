<# Step 2: install Active Directory Domain Services and create the forest. The server reboots automatically.
   Do NOT use victim.local as the domain name (the web apps use it). The DSRM password is typed at the prompt, never stored. #>
param([string]$Domain = "siem.lab", [string]$Netbios = "SIEM")
$ErrorActionPreference = "Stop"
$dsrm = Read-Host -AsSecureString "Directory Services Restore Mode (DSRM) password"
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Import-Module ADDSDeployment
Install-ADDSForest -DomainName $Domain -DomainNetbiosName $Netbios -InstallDns -SafeModeAdministratorPassword $dsrm -Force
