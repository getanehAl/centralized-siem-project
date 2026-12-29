# Windows Server 2019: Active Directory + Windows logs (VM 10.1.1.102)

Sources covered: **windows_os** (Security / System / Application) and the **Active Directory** part of **directory**.
VM: 2 vCPU, 2.5-3 GB RAM, 40-60 GB thin disk, network VMnet1 (10.1.1.0/24). The evaluation ISO needs no product key.

1. Install Windows Server 2019 Standard Evaluation (Desktop Experience). Install VMware Tools. Snapshot `server-installed`.
2. Copy the repo's `scripts\windows` folder and the Splunk forwarder `.msi` into the VM (drag and drop or shared folder).
3. Elevated PowerShell: `Set-ExecutionPolicy -Scope Process Bypass`, then
   - `.\01_network_and_rename.ps1`   then `Restart-Computer`
   - `.\02_promote_dc.ps1`           (asks for the DSRM password; the server reboots)
   - log in as `SIEM\Administrator`, then `.\03_ad_content_and_audit.ps1`   (users alice/bob/carol/svc-backup, group LabAdmins, audit policy, lockout policy)
   Snapshot `dc-ready`.
4. Install the forwarder: `.\install_splunk_uf.ps1 -MsiPath C:\Temp\<forwarder>.msi` (asks for a forwarder admin password; 8+ characters, not committed).
   It installs the config from `splunk\forwarders\windows` (Security, System, Application, Directory Service to index `siem_os`).
   **Forwarder already installed (for example with the installer wizard)?** Run `.\deploy_uf_config.ps1` instead. It applies the lab config and removes the
   wizard's own WinEventLog stanzas, which override app settings and would send everything unfiltered to the `main` index.
5. Check connectivity: `Test-NetConnection 10.1.1.101 -Port 9997` must say `TcpTestSucceeded : True`.
6. Generate events: `.\generate_ad_activity.ps1`.
7. Verify in Splunk (Last 15 minutes):
   - ``index=siem_os sourcetype=WinEventLog | stats count by host, EventCode``
   - ``index=siem_os sourcetype=WinEventLog source_type=directory | stats count by event_action, event_outcome``
   - ``index=siem_os EventCode=4625 | table _time user srcip Logon_Type``

Event IDs used: 4624/4625 logon success/failure, 4740 lockout, 4768/4769/4771 Kerberos, 4720 user created, 4728/4732/4756 group membership,
5136 directory object modified. The regexes in `props.conf [WinEventLog]` parse the classic text format (`renderXml = false`).
Security: the Security log is read by the forwarder running as Local System (needed for that log); the forwarder admin password is local-only;
the domain uses a lab name (`siem.lab`) that never touches the company network (isolated VMnet1).

## Volume control (only relevant events)
`splunk/forwarders/windows/inputs.conf` collects the Security log with blacklists (logoff, handle and Filtering Platform noise, service logons, machine-account
Kerberos tickets) and uses event-ID whitelists for System and Application. The indexer additionally routes every `WinEventLog` event to `siem_os`
(`transforms.conf: siem_route_win_index`), so the index is correct even if a forwarder was installed with defaults.
A lab domain controller produces a few MB per day with these filters, far below the 500 MB/day trial limit.

## Troubleshooting (run on the Windows Server, elevated PowerShell)
1. `.\check_forwarder.ps1` shows: service status, whether port 9997 is reachable, the effective inputs and which file each setting comes from,
   forwarder errors, and the newest 4625 events in the local log.
2. In Splunk, the dashboard **Windows Server and Active Directory** has a *Pipeline health* panel (index, host, channel) that shows where events landed.
3. If events are in `main` or the filters seem ignored, look at step 3 of `check_forwarder.ps1`: a stanza coming from `etc\system\local\inputs.conf` means the
   wizard config is still active. Run `.\deploy_uf_config.ps1` again.
4. If fields such as `user` or `srcip` are empty: the regexes in `props.conf [WinEventLog]` expect the classic text format; keep `renderXml = false`.
