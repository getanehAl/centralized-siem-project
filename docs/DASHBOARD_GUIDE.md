# Dashboards: configuration and how to use / change them

All 8 dashboards are Splunk Simple XML files in the app, deployed with it (no manual clicking):
`splunk/siem_lab/default/data/ui/views/`. Open them in Splunk: **Apps > SIEM Lab** (navigation bar).

| Dashboard | File | Purpose |
|---|---|---|
| **SIEM Lab - SOC Overview** | `siem_soc_overview.xml` | All sources: events over time by source, authentication outcomes, web traffic, top source IPs of failed logins, recent security events |
| **Apache Web Server** | `siem_webserver.xml` | Web server source: request volume, status classes, methods, top URLs, error log |
| **DVWA - Web Application Activity** | `siem_dvwa_webapp.xml` | Web application source: failed/successful logins, suspicious payloads, module access, top IPs, matching web server traffic, pipeline health |
| **Linux OS - System & Auth Activity** | `siem_linux_os.xml` | Linux source: auth/syslog volume, sudo and authentication activity |
| **Windows Server and Active Directory** | `siem_windows_ad.xml` | Windows and directory source: failed/successful logons, lockouts, directory changes, Kerberos, logon types, pipeline health |
| **Container Application Activity** | `siem_containers.xml` | Container source: Docker/container application request volume, status outcomes, errors, and pipeline health |
| **Cloud Provider - AWS CloudTrail** | `siem_aws_cloudtrail.xml` | Cloud audit source: IAM/API activity, privileged actions, error codes, and source IPs |
| **SaaS Application API - GitHub** | `siem_saas_github.xml` | SaaS audit source: repository/org audit actions, actor activity, rate-limit/API collector health |

## Dashboard Screenshots

### 0. SIEM Lab - SOC Overview (`siem_soc_overview.xml`)
![SIEM Lab - SOC Overview](screenshots/0.%20SOC%20Overview.png)

### 1. Apache Web Server (`siem_webserver.xml`)
![Apache Web Server](screenshots/1.%20Web%20Server.png)

### 2. DVWA - Web Application Activity (`siem_dvwa_webapp.xml`)
![DVWA - Web Application Activity](screenshots/2.%20Web%20Application.png)

### 3. Linux OS - System & Auth Activity (`siem_linux_os.xml`)
![Linux OS - System & Auth Activity](screenshots/3.%20Linux%20OS.png)

### 4. Windows Server and Active Directory (`siem_windows_ad.xml`)
![Windows Server and Active Directory](screenshots/4.%20Windows%20and%20Active%20Directory.png)

### 5. Container Application (`siem_containers.xml`)
![Container Application](screenshots/5.%20Container%20Application.png)

### 6. Cloud Provider - AWS CloudTrail (`siem_aws_cloudtrail.xml`)
![Cloud Provider - AWS CloudTrail](screenshots/6.%20Cloud%20Provider.png)

### 7. SaaS Application API - GitHub (`siem_saas_github.xml`)
![SaaS Application API - GitHub](screenshots/7.%20SaaS%20Application%20API.png)

## DVWA dashboard panels
| Panel | Search (index `siem_app`) |
|---|---|
| Failed / successful logins, suspicious payloads, distinct IPs | `sourcetype="siem:webapp:json" app=DVWA event_action=login event_outcome=failure \| stats count` (and variants) |
| Application events over time by action | `... \| timechart span=1h count by event_action` |
| Login outcomes | `... event_action=login \| stats count by event_outcome` |
| Vulnerable-module access | `... event_action=module_access \| fillnull value=false suspicious \| chart count over module by suspicious` |
| Suspicious requests | `... suspicious=true \| table _time srcip user module security_level payload_sample` |
| Top source IPs | `... \| stats count AS events count(eval(event_outcome="failure")) AS failures count(eval(suspicious="true")) AS suspicious_requests by srcip` |
| Web server traffic | `sourcetype="siem:apache:json" `webapp_url` \| timechart span=1h count by status` |
| Pipeline health | events per sourcetype and last-seen time, always the last 60 minutes |

Inputs: **time range** (default last 24 hours) and **source IP** filter (`*` = all). The macro `webapp_url` (`macros.conf`) holds the app path (`url="/DVWA*"`).

## Performance choices
Panels name the index and sourcetype (small scans), default to 24 hours, never use real-time searches, and the dashboard has no auto-refresh.

## Change or extend it (live)
1. Open the dashboard, **Edit > Source**, change a `<query>` or add a `<panel>`, **Save**. Or open a panel's search with the magnifier icon.
2. To make the change permanent in the repo, copy the file back from `/opt/splunk/etc/apps/siem_lab/local/data/ui/views/` (UI edits are saved in `local/`) over `default/data/ui/views/` and commit.
3. After editing files on disk run `https://victim.local:8000/en-US/_bump` (or restart Splunk).